/*
 * Tor-Mail client: API calls, local key storage, and encrypted send / read.
 * Depends on crypto.js. Private keys are stored only passphrase-encrypted, and unlocked keys live in
 * memory only (a page reload means entering the passphrase again).
 */
(function (root) {
  'use strict';
  var C = root.TorMailCrypto;

  function ApiError(status, detail, retryAfter, data) {
    this.name = 'ApiError'; this.status = status; this.detail = detail; this.retryAfter = retryAfter || null; this.data = data || null;
    this.message = detail;
  }
  ApiError.prototype = Object.create(Error.prototype);

  function KeyChangedError(username, oldFpr, newFpr) {
    this.name = 'KeyChangedError'; this.username = username; this.oldFingerprint = oldFpr; this.newFingerprint = newFpr;
    this.message = 'The encryption key for ' + username + ' has changed since you last wrote to them.';
  }
  KeyChangedError.prototype = Object.create(Error.prototype);

  var state = { csrf: null, username: null, isAdmin: false, unlocked: [] };
  var listeners = [];
  function emit() { listeners.forEach(function (f) { try { f(); } catch (e) { /* listener errors must not break crypto state */ } }); }
  var recipCache = {};  // recipient keys already checked against the pins (short-lived)
  var keyCache = {};   // sender public keys looked up while reading mail (cleared on lock, logout, login)

  async function request(method, path, body) {
    var headers = { 'Accept': 'application/json' };
    var raw = body instanceof Uint8Array;                       // encrypted attachments are sent as raw bytes
    if (body !== undefined) { headers['Content-Type'] = raw ? 'application/octet-stream' : 'application/json'; }
    if (method !== 'GET' && state.csrf) { headers['X-CSRF-Token'] = state.csrf; }
    var res = await fetch(path, { method: method, headers: headers, credentials: 'same-origin', cache: 'no-store',
      body: body === undefined ? undefined : (raw ? body : JSON.stringify(body)) });
    if (res.status === 204) { return null; }
    var data = null;
    try { data = await res.json(); } catch (e) { /* non-JSON error */ }
    if (!res.ok) {
      var d = data && data.detail;
      throw new ApiError(res.status, typeof d === 'string' ? d : (Array.isArray(d) && d[0] ? d[0].msg : 'Request failed'),
        res.headers.get('Retry-After'), data);
    }
    return data;
  }

  async function requestBytes(path) {
    var res = await fetch(path, { method: 'GET', credentials: 'same-origin', cache: 'no-store' });
    if (!res.ok) { throw new ApiError(res.status, 'Request failed'); }
    return new Uint8Array(await res.arrayBuffer());
  }

  // ---- account ------------------------------------------------------------------------------------------
  async function session() {
    var me = await request('GET', '/api/auth/me');
    state.csrf = me.csrf_token; state.username = me.username; state.isAdmin = !!me.is_admin; state.serverOnion = me.server_onion || null; emit();
    return me;
  }
  async function register(username, password, onProgress) {
    var ch = await request('GET', '/api/auth/pow-challenge');
    var nonce = await C.solvePow(ch.challenge, onProgress);
    var me = await request('POST', '/api/auth/register', { username: username, password: password, pow_challenge: ch.challenge, pow_nonce: nonce });
    state.csrf = me.csrf_token; state.username = me.username; state.unlocked = []; keyCache = {}; recipCache = {}; emit();
    return me;
  }
  async function login(username, password, totp) {
    var payload = { username: username, password: password };
    if (totp) { payload.totp = totp; }
    var me = await request('POST', '/api/auth/login', payload);
    state.csrf = me.csrf_token; state.username = me.username; state.unlocked = []; keyCache = {}; recipCache = {}; emit();
    return me;
  }
  async function logout() {
    await request('POST', '/api/auth/logout');
    state.csrf = null; state.username = null; state.unlocked = []; keyCache = {}; recipCache = {};   // drop unlocked keys with the session
    emit();
  }

  // ---- local key storage ----------------------------------------------------------------------------------
  function storeKey(name) { return 'tormail:keys:' + name; }
  function localKeys(username) {
    try { return JSON.parse(localStorage.getItem(storeKey(username)) || '[]'); } catch (e) { return []; }
  }
  function saveLocalKeys(username, list) {
    try { localStorage.setItem(storeKey(username), JSON.stringify(list)); return true; } catch (e) { return false; }
  }
  async function addLocalKey(username, armoredPrivate) {
    if (!(await C.isPassphraseProtected(armoredPrivate))) { throw new Error('Refusing to store a private key that is not passphrase-protected'); }
    var fpr = await C.privateFingerprint(armoredPrivate), list = localKeys(username);
    var rest = [];
    for (var i = 0; i < list.length; i++) { if ((await C.privateFingerprint(list[i])) !== fpr) { rest.push(list[i]); } }
    return saveLocalKeys(username, [armoredPrivate].concat(rest));   // newest first
  }
  async function unlockLocal(passphrase) {
    var list = localKeys(state.username);
    if (!list.length) { throw new Error('No private key stored in this browser. Import your backup first.'); }
    state.unlocked = await C.unlock(list, passphrase);
    emit();
    return state.unlocked.length;
  }
  function lock() { state.unlocked = []; keyCache = {}; recipCache = {}; emit(); }
  function forgetLocalData(username) {
    try { localStorage.removeItem(storeKey(username)); localStorage.removeItem('tormail:contacts:' + username); } catch (e) { /* ignore */ }
  }

  // ---- key API --------------------------------------------------------------------------------------------
  async function getMyKey() {
    try { return await request('GET', '/api/keys/me'); } catch (e) { if (e.status === 404) { return null; } throw e; }
  }
  function putMyKey(publicKey, fingerprint, encryptedPrivateKey) {
    var body = { public_key: publicKey, fingerprint: fingerprint };
    if (encryptedPrivateKey) { body.encrypted_private_key = encryptedPrivateKey; }
    return request('PUT', '/api/keys/me', body);
  }
  function deleteServerBackup() { return request('DELETE', '/api/keys/me/backup'); }
  async function fetchServerBackup() { return (await request('GET', '/api/keys/me/backup')).encrypted_private_key; }

  // Contacts pin the first key seen for each user (trust on first use). A later change is surfaced, never silent.
  function contactsKey() { return 'tormail:contacts:' + state.username; }
  function contacts() { try { return JSON.parse(localStorage.getItem(contactsKey()) || '{}'); } catch (e) { return {}; } }
  function saveContacts(c) { try { localStorage.setItem(contactsKey(), JSON.stringify(c)); } catch (e) { /* storage unavailable */ } }
  function markVerified(username, fingerprint) {
    var c = contacts(); c[username] = { fingerprint: fingerprint, verified: true }; saveContacts(c);
    delete keyCache[username]; delete recipCache[username];
  }

  // opts.acceptChange: allow a changed key and re-pin it (send flow, after the user agreed).
  // opts.readOnly: never touch the pins (used when reading mail).
  async function fetchVerifiedKey(username, opts) {
    opts = opts || {};
    var rec;
    try { rec = await request('GET', '/api/users/' + encodeURIComponent(username) + '/key'); }
    catch (e) { if (e && e.status === 410 && e.data && e.data.revoked) { throw await revokedError(username, e.data); } throw e; }
    var key = await C.readPublicKey(rec.public_key);
    var actual = C.fingerprintOf(key);
    if (actual !== rec.fingerprint) { throw new Error('The server returned a key whose fingerprint does not match for ' + username); }
    var c = contacts(), pinned = c[username];
    var changed = !!(pinned && pinned.fingerprint !== actual);
    if (opts.readOnly) {
      return { armored: rec.public_key, fingerprint: actual, changed: changed, verified: !!(pinned && !changed && pinned.verified) };
    }
    if (changed && !opts.acceptChange) { throw new KeyChangedError(username, pinned.fingerprint, actual); }
    if (!pinned || changed) { c[username] = { fingerprint: actual, verified: false }; saveContacts(c); }
    return { armored: rec.public_key, fingerprint: actual, changed: false, verified: !!(c[username] && c[username].verified) };
  }

  // The server says this person revoked their key. We check the proof against the key we pinned earlier, so the server cannot make us
  // distrust someone with a made-up revocation, and we say plainly how sure we are.
  async function revokedError(username, data) {
    var pinned = contacts()[username], proof = null;
    if (pinned && data.revocation_certificate) { proof = await C.checkRevocation(data.revocation_certificate, pinned.fingerprint); }
    var how = !pinned ? ' (you have no saved key for them, so this could not be checked)'
      : proof && proof.valid ? ' (the revocation matches the key you saved, so it is genuine)'
      : ' WARNING: the proof does not match the key you saved. Do not trust this; ask them another way.';
    var e = new Error(username + ' revoked their key and cannot receive new messages until they create a new one' + how + '.');
    e.name = 'RevokedKeyError'; e.username = username; e.verified = !!(proof && proof.valid);
    return e;
  }

  // ---- key revocation and history ------------------------------------------------------------------------
  function currentSigner(mine) {
    return state.unlocked.filter(function (k) { return C.fingerprintOf(k) === mine.fingerprint; })[0] || null;
  }
  // The certificate can be made now and kept safe: if the key is ever lost, publishing it still stops new mail to that key.
  async function makeRevocationCertificate(reason, text) {
    var mine = await getMyKey();
    if (!mine) { throw new Error('You have no key to revoke.'); }
    var signer = currentSigner(mine);
    if (!signer) { throw new Error('Unlock your current key first.'); }
    return { fingerprint: mine.fingerprint, certificate: await C.makeRevocation(signer, reason, text) };
  }
  async function publishRevocation(certificate) {
    var mine = await getMyKey();
    if (!mine) { throw new Error('You have no active key to revoke.'); }
    var check = await C.checkRevocation(certificate, mine.fingerprint);
    if (!check.valid) { throw new Error('That is not a revocation certificate for your current key (' + C.formatFingerprint(mine.fingerprint) + '). Nothing was sent.'); }
    return request('POST', '/api/keys/me/revoke', { revocation_certificate: certificate });
  }
  function keyHistory() { return request('GET', '/api/keys/me/history'); }

  // This server's own onion address, or null when federation is off. Used to write the sender as name@server.onion in mail to other servers.
  async function serverOnion() {
    if (state.serverOnion === undefined) { var me = await request('GET', '/api/auth/me'); state.serverOnion = me.server_onion || null; }
    return state.serverOnion;
  }
  function isRemote(addr) { return String(addr).indexOf('@') !== -1; }
  // `alice` and `alice@<our own onion>` are the same local person.
  function sameAddress(a, b, own) {
    function strip(x) { x = String(x || ''); return own && x.slice(-(own.length + 1)) === '@' + own ? x.slice(0, -(own.length + 1)) : x; }
    return strip(a) === strip(b);
  }

  // ---- mail -----------------------------------------------------------------------------------------------
  async function send(to, subject, body, opts) {
    opts = opts || {};
    if (!state.unlocked.length) { throw new Error('Unlock your key first'); }
    var mine = await getMyKey();
    if (!mine) { throw new Error('Set up your encryption key first'); }
    var myKey = await C.readPublicKey(mine.public_key);
    if (C.fingerprintOf(myKey) !== mine.fingerprint) { throw new Error('Your key on the server does not match its fingerprint'); }
    var signer = state.unlocked.filter(function (k) { return C.fingerprintOf(k) === mine.fingerprint; })[0];
    if (!signer) { throw new Error('The unlocked key is not your current key. Import the backup for your current key.'); }
    var names = to.map(function (n) { return n.trim().toLowerCase(); });
    var recips = [];
    for (var i = 0; i < names.length; i++) {
      var accept = (opts.acceptKeyChange || []).indexOf(names[i]) !== -1;
      recips.push((await fetchVerifiedKey(names[i], { acceptChange: accept })).armored);
    }
    var own = await serverOnion();
    var from = own && names.some(isRemote) ? state.username + '@' + own : state.username;   // recipients on other servers need the full address
    var armored = await C.encryptMessage({ signingKey: signer, senderPublic: mine.public_key, recipientPublics: recips,
      from: from, to: names, subject: subject, body: body, thread: opts.thread });
    if (opts.scheduleAt) {         // encrypted and signed now; the server holds the finished ciphertext until the chosen time
      return request('POST', '/api/scheduled', { recipients: names, ciphertext: armored, deliver_at: opts.scheduleAt.toISOString() });
    }
    return request('POST', '/api/messages', { recipients: names, ciphertext: armored });
  }

  // Decrypts one server item (from list or get). Returns text fields plus honest trust indicators.
  async function open(item, folder) {
    if (!state.unlocked.length) { throw new Error('Unlock your key first'); }
    var claimedSender = folder === 'sent' ? state.username : item.sender;
    var senderPub = null, senderVerified = false, senderChanged = false, senderFpr = null;
    if (claimedSender) {
      try {
        var k = keyCache[claimedSender] || (keyCache[claimedSender] = await fetchVerifiedKey(claimedSender, { readOnly: true }));
        senderPub = k.armored; senderVerified = k.verified; senderChanged = k.changed; senderFpr = k.fingerprint;
      } catch (e) { senderPub = null; delete keyCache[claimedSender]; }
    }
    var out = await C.decryptMessage({ armored: item.ciphertext, keys: state.unlocked, senderPublic: senderPub });
    var p = out.payload, own = await serverOnion();
    return {
      id: item.id, subject: p.subject, body: p.body, to: p.to, from: p.from, sentAt: p.client_ts, thread: p.thread || null,
      signature: out.signature,                                  // 'valid' only if signed by the sender's current key
      senderFingerprint: senderFpr,
      senderKeyChanged: senderChanged,                           // sender's key differs from the one you pinned
      senderKeyVerified: senderVerified,                         // user compared the fingerprint out of band
      senderMismatch: !!claimedSender && !sameAddress(p.from, claimedSender, own),   // server says one sender, signed contents say another
      remote: item.remote || [],      // delivery state per recipient on other servers (sent mail only)
      senderServer: claimedSender && isRemote(claimedSender) ? claimedSender.split('@')[1] : null,   // set when the sender is on another server
    };
  }

  // ---- conversations --------------------------------------------------------------------------------------
  // Everything is decrypted here: the server cannot tell which messages belong together. We read the newest messages of Inbox and Sent
  // (up to CONVO_SCAN each), decrypt them, and keep those carrying the same signed conversation id.
  var CONVO_SCAN = 50;
  async function conversation(thread, exceptFolder, exceptId) {
    if (!C.isThreadId(thread)) { return { items: [], scanned: 0 }; }
    var out = [], scanned = 0;
    for (var f of ['inbox', 'sent']) {
      var page = await list(f, null, CONVO_SCAN);
      for (var it of page.items) {
        scanned++;
        if (it.id === exceptId && f === exceptFolder) { continue; }
        try {
          var v = await open(it, f);
          if (v.thread === thread) { out.push({ folder: f, id: it.id, from: v.from, to: v.to, body: v.body, signature: v.signature, when: Date.parse(it.delivered_at || it.created_at) || 0 }); }
        } catch (e) { /* not readable with the keys in this browser: skip it */ }
      }
    }
    out.sort(function (a, b) { return a.when - b.when; });      // server time, not the sender's clock
    return { items: out, scanned: scanned, limit: CONVO_SCAN };
  }

  // ---- drafts ---------------------------------------------------------------------------------------------
  // A draft is encrypted and signed in this browser to your own key only. The server stores it as an opaque blob and cannot see recipients or text.
  async function saveDraft(id, fields) {
    var me = await identity();
    var armored = await C.encryptObject({ signingKey: me.signer, publics: [me.publicKey],
      object: { v: 1, kind: 'draft', to: String(fields.to || ''), subject: String(fields.subject || ''), body: String(fields.body || ''), thread: C.isThreadId(fields.thread) ? fields.thread : null, saved: Date.now() } });
    return id ? request('PUT', '/api/drafts/' + id, { ciphertext: armored }) : request('POST', '/api/drafts', { ciphertext: armored });
  }
  async function openDraft(item) {
    var me = await identity();
    var out = await C.decryptObject({ armored: item.ciphertext, keys: state.unlocked, senderPublics: [me.publicKey] });
    var o = out.object;
    if (out.signature !== 'valid' || o.kind !== 'draft') { throw new Error('This draft was not written by your key.'); }
    return { id: item.id, to: String(o.to || ''), subject: String(o.subject || ''), body: String(o.body || ''), thread: C.isThreadId(o.thread) ? o.thread : null, saved: o.saved || null, updatedAt: item.updated_at };
  }


  // ---- labels ---------------------------------------------------------------------------------------------
  // Your label names and which messages carry them live in ONE document, encrypted and signed in this browser to your own key.
  // The server stores it as an opaque blob with a version number, so it cannot learn what you call things or which mail you filed.
  var LABEL_NAME_MAX = 30, LABEL_MAX = 50, LABEL_ASSIGN_MAX = 5000;
  var labelDoc = null;
  function cleanLabel(name) { return String(name || '').replace(/\s+/g, ' ').trim(); }
  async function loadLabels() {
    var r = await request('GET', '/api/labels');
    if (!r.ciphertext) { labelDoc = { version: 0, labels: [], assign: {} }; return labelDoc; }
    var me = await identity();
    var out = await C.decryptObject({ armored: r.ciphertext, keys: state.unlocked, senderPublics: [me.publicKey] });
    var o = out.object;
    if (out.signature !== 'valid' || o.kind !== 'labels' || !Array.isArray(o.labels) || typeof o.assign !== 'object' || !o.assign) { throw new Error('Your labels were not written by your key.'); }
    labelDoc = { version: r.version, labels: o.labels.map(String), assign: o.assign };
    return labelDoc;
  }
  // mutate(doc) edits a fresh copy of the document; if another tab saved first the server answers 409 and we reload and apply it again.
  async function changeLabels(mutate) {
    for (var attempt = 0; attempt < 3; attempt++) {
      var doc = await loadLabels();
      mutate(doc);
      Object.keys(doc.assign).forEach(function (id) { if (!doc.assign[id].length) { delete doc.assign[id]; } });
      if (doc.labels.length > LABEL_MAX) { throw new Error('You can have at most ' + LABEL_MAX + ' labels.'); }
      if (Object.keys(doc.assign).length > LABEL_ASSIGN_MAX) { throw new Error('Too many labelled messages. Remove some labels first.'); }
      var me = await identity();
      var armored = await C.encryptObject({ signingKey: me.signer, publics: [me.publicKey],
        object: { v: 1, kind: 'labels', labels: doc.labels, assign: doc.assign, saved: Date.now() } });
      try {
        var r = await request('PUT', '/api/labels', { ciphertext: armored, base_version: doc.version });
        doc.version = r.version; labelDoc = doc;
        return doc;
      } catch (e) { if (!(e && e.status === 409)) { throw e; } }
    }
    throw new Error('Your labels keep changing in another tab. Try again.');
  }
  // Add (or remove) one label on a set of message ids.
  function setLabel(ids, name, on) {
    name = cleanLabel(name);
    if (!name) { return Promise.reject(new Error('Type a label name.')); }
    if (name.length > LABEL_NAME_MAX) { return Promise.reject(new Error('Label names are at most ' + LABEL_NAME_MAX + ' characters.')); }
    return changeLabels(function (doc) {
      var known = doc.labels.some(function (l) { return l.toLowerCase() === name.toLowerCase(); });
      var canon = known ? doc.labels.filter(function (l) { return l.toLowerCase() === name.toLowerCase(); })[0] : name;
      if (on && !known) { doc.labels.push(name); }
      ids.forEach(function (id) {
        var cur = (doc.assign[id] || []).filter(function (l) { return l !== canon; });
        if (on) { cur.push(canon); }
        doc.assign[id] = cur;
      });
    });
  }
  function deleteLabel(name) {
    return changeLabels(function (doc) {
      doc.labels = doc.labels.filter(function (l) { return l !== name; });
      Object.keys(doc.assign).forEach(function (id) { doc.assign[id] = doc.assign[id].filter(function (l) { return l !== name; }); });
    });
  }

  // ---- generic encrypted documents (contacts, chat folders) ---------------------------------------------------
  // Same scheme as labels: one document per kind, encrypted and signed in this browser to your own key; the server keeps an opaque blob.
  async function loadDoc(kind) {
    var r = await request('GET', '/api/docs/' + kind);
    if (!r.ciphertext) { return { version: 0, data: null }; }
    var me = await identity();
    var out = await C.decryptObject({ armored: r.ciphertext, keys: state.unlocked, senderPublics: [me.publicKey] });
    if (out.signature !== 'valid' || out.object.kind !== kind) { throw new Error('This document was not written by your key.'); }
    return { version: r.version, data: out.object.data };
  }
  // mutate(data) receives the current data (or null) and returns the new data; a stale save is reloaded and re-applied.
  async function changeDoc(kind, mutate) {
    for (var attempt = 0; attempt < 3; attempt++) {
      var cur = await loadDoc(kind), data = mutate(cur.data);
      var me = await identity();
      var armored = await C.encryptObject({ signingKey: me.signer, publics: [me.publicKey], object: { v: 1, kind: kind, data: data, saved: Date.now() } });
      try {
        var r = await request('PUT', '/api/docs/' + kind, { ciphertext: armored, base_version: cur.version });
        return { version: r.version, data: data };
      } catch (e) { if (!(e && e.status === 409)) { throw e; } }
    }
    throw new Error('This keeps changing in another tab. Try again.');
  }

  // ---- helpers for chat -------------------------------------------------------------------------------------
  // Your signing key and public key, checked against the fingerprint the server holds.
  async function identity() {
    if (!state.unlocked.length) { throw new Error('Unlock your key first'); }
    var mine = await getMyKey();
    if (!mine) { throw new Error('Set up your encryption key first'); }
    var pub = await C.readPublicKey(mine.public_key);
    if (C.fingerprintOf(pub) !== mine.fingerprint) { throw new Error('Your key on the server does not match its fingerprint'); }
    var signer = state.unlocked.filter(function (k) { return C.fingerprintOf(k) === mine.fingerprint; })[0];
    if (!signer) { throw new Error('The unlocked key is not your current key. Import the backup for your current key.'); }
    return { signer: signer, publicKey: mine.public_key, fingerprint: mine.fingerprint };
  }
  // Pinned (trust-on-first-use) public keys for people you are about to encrypt to. A changed key throws
  // KeyChangedError unless the caller lists that username in opts.accept. Checked keys are reused for 5 minutes.
  async function recipientKeys(usernames, opts) {
    opts = opts || {};
    var out = [], now = Date.now();
    for (var i = 0; i < usernames.length; i++) {
      var n = usernames[i], hit = recipCache[n];
      if (hit && now - hit.t < 300000 && (opts.accept || []).indexOf(n) === -1) { out.push(hit.armored); continue; }
      var k = await fetchVerifiedKey(n, { acceptChange: (opts.accept || []).indexOf(n) !== -1 });
      recipCache[n] = { t: now, armored: k.armored };
      out.push(k.armored);
    }
    return out;
  }
  // Keys used only to check signatures on things you read. Never touches the pins.
  async function senderKey(username) {
    if (!username) { return null; }
    try { return keyCache[username] || (keyCache[username] = await fetchVerifiedKey(username, { readOnly: true })); }
    catch (e) { delete keyCache[username]; return null; }
  }

  function list(folder, cursor, limit) {
    var q = [];
    if (cursor) { q.push('cursor=' + encodeURIComponent(cursor)); }
    if (limit) { q.push('limit=' + limit); }
    return request('GET', '/api/mailbox/' + folder + (q.length ? '?' + q.join('&') : ''));
  }

  root.TorMail = {
    ApiError: ApiError, KeyChangedError: KeyChangedError, state: state, request: request, requestBytes: requestBytes,
    session: session, register: register, login: login, logout: logout,
    localKeys: localKeys, addLocalKey: addLocalKey, unlockLocal: unlockLocal, lock: lock, forgetLocalData: forgetLocalData,
    onChange: function (f) { listeners.push(f); return function () { listeners = listeners.filter(function (x) { return x !== f; }); }; },
    getMyKey: getMyKey, putMyKey: putMyKey, deleteServerBackup: deleteServerBackup, fetchServerBackup: fetchServerBackup,
    fetchVerifiedKey: fetchVerifiedKey, contacts: contacts, markVerified: markVerified,
    conversation: conversation, loadDoc: loadDoc, changeDoc: changeDoc,
    makeRevocationCertificate: makeRevocationCertificate, publishRevocation: publishRevocation, keyHistory: keyHistory,
    listScheduled: function () { return request('GET', '/api/scheduled'); },
    cancelScheduled: function (id) { return request('DELETE', '/api/scheduled/' + id); },
    saveDraft: saveDraft, openDraft: openDraft,
    loadLabels: loadLabels, setLabel: setLabel, deleteLabel: deleteLabel, cleanLabel: cleanLabel,
    listDrafts: function () { return request('GET', '/api/drafts'); }, getDraft: function (id) { return request('GET', '/api/drafts/' + id); },
    deleteDraft: function (id) { return request('DELETE', '/api/drafts/' + id); },
    send: send, open: open, list: list, identity: identity, recipientKeys: recipientKeys, senderKey: senderKey, serverOnion: serverOnion, sameAddress: sameAddress, isRemote: isRemote,
    del: function (folder, id) { return request('DELETE', '/api/mailbox/' + folder + '/' + id); },
    setRead: function (id, v) { return request('POST', '/api/mailbox/inbox/' + id + '/read', { is_read: v }); },
  };
})(typeof globalThis !== 'undefined' ? globalThis : window);
