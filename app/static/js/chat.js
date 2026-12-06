/*
 * Tor-Mail chat engine. Everything readable (text, replies, reactions, edits, file names, group titles, files)
 * is encrypted and signed in this browser; the server only moves ciphertext and enforces membership.
 *
 * Event kinds inside the encrypted payload (all carry the chat id, the sender and a unique id):
 *   msg   {text, reply, files:[{blob,name,mime,size}]}
 *   edit  {target, text}            honoured only if validly signed by the original sender
 *   react {target, emoji|null}      honoured only if validly signed; one reaction per person per message
 * Group titles live in an encrypted "meta" payload on the chat. Nothing decrypted is ever written to storage.
 */
(function (root) {
  'use strict';
  var M = root.TorMail, C = root.TorMailCrypto, F = root.TorFiles;
  var EMOJI = ['👍', '❤️', '😂', '😮', '😢', '🙏'];
  var TTL_LABELS = [[0, 'Off'], [30, '30 seconds'], [300, '5 minutes'], [3600, '1 hour'], [86400, '1 day'], [604800, '1 week']];
  var LIMITS = { text: 8000, files: 6, fileBytes: 1500000 };
  var UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

  var chats = {};            // id -> chat item from the server
  var stores = {};           // id -> { events: {seq: ev}, deleted: {seq:1}, min, max, more, busy }
  var titles = {};           // meta ciphertext -> title
  var details = {};          // meta ciphertext -> {description, avatar (base64 JPEG)} from an admin-signed meta
  var avatarUrls = {};       // meta ciphertext -> blob: URL of the avatar
  var rosters = {};          // meta ciphertext -> member list signed by a group admin (null if absent or not trustworthy)
  var previews = {};         // last message id -> short text
  var files = {};            // blob id -> { url, signature, mime }
  var listeners = [];
  var poll = { gen: 0, running: false, cursor: null, lastFull: 0 };

  function emit(type, id) { listeners.forEach(function (f) { try { f(type, id); } catch (e) { /* a view error must not stop syncing */ } }); }
  // Delivery state of my messages to people on other servers. Polled while something is still pending, then left alone.
  var deliveryTimers = {};
  async function refreshDelivery(chatId) {
    var c = chats[chatId];
    if (!c || !c.members.some(function (m) { return m.remote; })) { return; }
    clearTimeout(deliveryTimers[chatId]);
    try {
      var r = await M.request('GET', '/api/chats/' + chatId + '/delivery');
      storeFor(chatId).delivery = r.states || {};
      emit('chat', chatId);
      var pending = Object.keys(r.states || {}).some(function (k) { return r.states[k] === 'queued' || r.states[k] === 'retrying'; });
      if (pending) { deliveryTimers[chatId] = setTimeout(function () { refreshDelivery(chatId); }, 8000); }
    } catch (e) { /* the next send or open tries again */ }
  }

  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function me() { return M.state.username; }

  function uuid4() {
    var b = root.crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128;
    var h = Array.prototype.map.call(b, function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
  }

  // ---- preferences (this browser only) ---------------------------------------------------------------------
  function prefKey() { return 'tormail:prefs:' + me(); }
  function prefs() {
    var p = {};
    try { p = JSON.parse(localStorage.getItem(prefKey()) || '{}'); } catch (e) { p = {}; }
    p.receipts = p.receipts !== false;
    return p;
  }
  function setPref(name, value) {
    var p = prefs(); p[name] = value;
    try { localStorage.setItem(prefKey(), JSON.stringify(p)); } catch (e) { /* storage unavailable */ }
    emit('chats');
  }
  // Pin / mute / archive are personal view settings kept in this browser only. The service is never told which chats
  // you pin or mute, so it learns nothing new from them (they do not sync between your devices).
  function flagKey() { return 'tormail:chatflags:' + me(); }
  function flags() { try { return JSON.parse(localStorage.getItem(flagKey()) || '{}'); } catch (e) { return {}; } }
  function flag(chatId, name) { var f = flags()[chatId]; return !!(f && f[name]); }
  function setFlag(chatId, name, on) {
    var all = flags(), f = all[chatId] || {};
    if (on) { f[name] = true; } else { delete f[name]; }
    if (Object.keys(f).length) { all[chatId] = f; } else { delete all[chatId]; }
    try { localStorage.setItem(flagKey(), JSON.stringify(all)); } catch (e) { /* storage unavailable */ }
    emit('chats');
  }
  function localReadKey() { return 'tormail:chatread:' + me(); }
  function localRead() { try { return JSON.parse(localStorage.getItem(localReadKey()) || '{}'); } catch (e) { return {}; } }
  function setLocalRead(id, seq) {
    var r = localRead(); r[id] = seq;
    try { localStorage.setItem(localReadKey(), JSON.stringify(r)); } catch (e) { /* ignore */ }
  }

  // ---- lookups ---------------------------------------------------------------------------------------------
  function list() {
    return Object.keys(chats).map(function (k) { return chats[k]; }).sort(function (a, b) { return a.updated_at < b.updated_at ? 1 : -1; });
  }
  function get(id) { return chats[id] || null; }
  function others(chat) { return chat.members.filter(function (m) { return m.username !== me(); }); }
  function title(chat) {
    if (chat.kind === 'direct') { var o = others(chat)[0]; return o ? o.username : 'Deleted account'; }
    return chat.meta_ciphertext && titles[chat.meta_ciphertext] ? titles[chat.meta_ciphertext] : 'Group chat';
  }
  function unread(chat) {
    // With read receipts off, "read" is tracked only in this browser; the server count can only be an upper bound.
    if (prefs().receipts) { return chat.unread; }
    var local = localRead()[chat.id] || 0;
    return Math.max(0, Math.min(chat.unread, chat.last_seq - local));
  }
  function unreadTotal() { return list().reduce(function (n, c) { return n + (unread(c) && !flag(c.id, 'muted') && !flag(c.id, 'archived') ? 1 : 0); }, 0); }
  function preview(chat) {
    var m = chat.last_message;
    if (!m) { return ''; }
    if (previews[m.id] !== undefined) { return previews[m.id]; }
    return m.ciphertext ? (M.state.unlocked.length ? '' : 'Locked') : 'New message';
  }
  function ttlLabel(seconds) {
    for (var i = 0; i < TTL_LABELS.length; i++) { if (TTL_LABELS[i][0] === (seconds || 0)) { return TTL_LABELS[i][1]; } }
    return seconds + ' s';
  }

  // ---- decoding --------------------------------------------------------------------------------------------
  function validEvent(p, chatId) {
    if (!p || p.v !== 1 || p.chat !== chatId || typeof p.from !== 'string' || typeof p.id !== 'string' || !UUID_RE.test(p.id)) { return false; }
    if (typeof p.ts !== 'number') { return false; }
    if (p.t === 'msg') {
      if (typeof p.text !== 'string' || p.text.length > LIMITS.text) { return false; }
      if (p.reply != null && !(typeof p.reply === 'string' && UUID_RE.test(p.reply))) { return false; }
      var fs = p.files == null ? [] : p.files;
      if (!Array.isArray(fs) || fs.length > LIMITS.files) { return false; }
      return fs.every(function (f) {
        return f && typeof f.blob === 'string' && UUID_RE.test(f.blob) && typeof f.name === 'string' && f.name.length <= 200 &&
          typeof f.mime === 'string' && f.mime.length <= 100 && Number.isInteger(f.size) && f.size >= 0;
      });
    }
    if (p.t === 'edit') { return typeof p.target === 'string' && UUID_RE.test(p.target) && typeof p.text === 'string' && p.text.length <= LIMITS.text; }
    if (p.t === 'react') { return typeof p.target === 'string' && UUID_RE.test(p.target) && (p.emoji === null || EMOJI.indexOf(p.emoji) !== -1); }
    return false;
  }

  // Chats with a person on another server have different ids on the two servers, so the signed contents bind to a name both sides can
  // compute: the two full addresses, sorted. A message copied into another conversation fails this check.
  async function bindId(chatId) {
    var c = chats[chatId], remote = c && c.members.filter(function (m) { return m.remote; })[0];
    if (!remote) { return chatId; }
    var own = await M.serverOnion();
    return 'fed:' + [me() + '@' + own, remote.username].sort().join('|');
  }
  async function myAddress(chatId) {
    var c = chats[chatId];
    return c && c.members.some(function (m) { return m.remote; }) ? me() + '@' + (await M.serverOnion()) : me();
  }

  async function decode(chatId, item) {
    var base = { seq: item.seq, sender: item.sender, expiresAt: item.expires_at ? Date.parse(item.expires_at) : null,
      createdAt: Date.parse(item.created_at), blobs: item.blobs || [], payload: null, signature: 'unverified', problem: null };
    if (!item.ciphertext) { base.problem = 'gone'; return base; }
    if (!M.state.unlocked.length) { base.problem = 'locked'; return base; }
    var sk = await M.senderKey(item.sender);
    try {
      var r = await C.decryptObject({ armored: item.ciphertext, keys: M.state.unlocked, senderPublics: sk ? [sk.armored] : [] });
      if (!validEvent(r.object, await bindId(chatId))) { base.problem = 'invalid'; return base; }
      base.payload = r.object; base.signature = r.signature;
      base.senderVerified = !!(sk && sk.verified); base.senderChanged = !!(sk && sk.changed); base.senderFingerprint = sk ? sk.fingerprint : null;
      base.mismatch = !!item.sender && !M.sameAddress(r.object.from, item.sender, await M.serverOnion());    // the server says one sender, the signed contents say another
    } catch (e) { base.problem = 'undecryptable'; }
    return base;
  }

  function storeFor(id) {
    return stores[id] || (stores[id] = { events: {}, deleted: {}, min: Infinity, max: 0, more: false, busy: Promise.resolve(), loaded: false });
  }
  function serialize(id, fn) {            // one sync operation per chat at a time
    var s = storeFor(id), run = s.busy.then(fn, fn);
    s.busy = run.catch(function () { /* errors go to the caller of run */ });
    return run;
  }
  async function absorb(id, items, deletedSeqs) {
    var s = storeFor(id);
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      if (s.events[it.seq] && s.events[it.seq].payload) { continue; }
      s.events[it.seq] = await decode(id, it);
      s.min = Math.min(s.min, it.seq); s.max = Math.max(s.max, it.seq);
    }
    s.deleted = {};
    (deletedSeqs || []).forEach(function (q) { s.deleted[q] = 1; delete s.events[q]; });
  }

  async function loadLatest(id) {
    return serialize(id, async function () {
      var s = storeFor(id), q = s.loaded ? '?after_seq=' + s.max + '&limit=100' : '?limit=40';
      var res = await M.request('GET', '/api/chats/' + id + '/messages' + q);
      await absorb(id, res.items, res.deleted_seqs);
      if (!s.loaded) { s.loaded = true; s.more = res.has_more; }
      emit('chat', id);
      if (chats[id] && chats[id].members.some(function (m) { return m.remote; })) { refreshDelivery(id); }
      return res.items.length;
    });
  }
  async function loadOlder(id) {
    return serialize(id, async function () {
      var s = storeFor(id);
      if (!s.more) { return 0; }
      var res = await M.request('GET', '/api/chats/' + id + '/messages?before_seq=' + s.min + '&limit=40');
      await absorb(id, res.items, res.deleted_seqs);
      s.more = res.has_more;
      emit('chat', id);
      return res.items.length;
    });
  }
  // Re-decrypt everything that could not be read earlier (after unlocking the key, or a sender key became available).
  async function redecode() {
    var ids = Object.keys(stores);
    for (var i = 0; i < ids.length; i++) {
      var s = stores[ids[i]];
      var pending = Object.keys(s.events).filter(function (q) { return !s.events[q].payload; });
      if (!pending.length) { continue; }
      s.loaded = false; s.events = {}; s.min = Infinity; s.max = 0;
      try { await loadLatest(ids[i]); } catch (e) { /* retried on the next open */ }
    }
  }

  // ---- timeline ---------------------------------------------------------------------------------------------
  function timeline(id, now) {
    now = now || Date.now();
    var s = stores[id], chat = chats[id];
    if (!s || !chat) { return []; }
    var seqs = Object.keys(s.events).map(Number).sort(function (a, b) { return a - b; });
    var out = [], byId = {}, seenEvents = {}, myName = me();
    seqs.forEach(function (seq) {
      var ev = s.events[seq];
      if (ev.expiresAt && ev.expiresAt <= now) { return; }
      var p = ev.payload;
      if (!p) { out.push({ key: 's' + seq, seq: seq, problem: ev.problem, from: ev.sender, mine: ev.sender === myName, ts: ev.createdAt }); return; }
      var trusted = ev.signature === 'valid' && !ev.mismatch;
      // Every event (message, edit, reaction) carries a unique id inside the signed payload. A second copy can only come
      // from a replay by the server, and must not undo a later edit or reaction.
      if (seenEvents[p.id]) { return; }
      seenEvents[p.id] = true;
      if (p.t === 'msg') {
        if (byId[p.id]) { return; }                          // a replayed copy of an earlier message
        var b = { key: 'm' + seq, seq: seq, id: p.id, from: ev.sender || p.from, mine: (ev.sender || p.from) === myName, text: p.text, ts: p.ts,
          files: (p.files || []).filter(function (f) { return ev.blobs.indexOf(f.blob) !== -1; }), reply: p.reply || null, reactions: {}, edited: false,
          signature: ev.signature, mismatch: !!ev.mismatch, senderChanged: !!ev.senderChanged, senderVerified: !!ev.senderVerified, expiresAt: ev.expiresAt };
        byId[p.id] = b; out.push(b);
      } else if (p.t === 'edit') {
        var t = byId[p.target];
        if (t && trusted && t.from === (ev.sender || p.from)) { t.text = p.text; t.edited = true; }
      } else if (p.t === 'react') {
        var r = byId[p.target];
        if (r && trusted) { if (p.emoji) { r.reactions[ev.sender || p.from] = p.emoji; } else { delete r.reactions[ev.sender || p.from]; } }
      }
    });
    out.forEach(function (b) {
      if (b.reply) { var q = byId[b.reply]; b.replyTo = q ? { from: q.from, text: q.text, files: q.files.length } : null; }
      if (b.mine && b.seq !== undefined && chat.members.some(function (m) { return m.remote; })) { b.delivery = (storeFor(chat.id).delivery || {})[b.seq] || 'queued'; }
      if (b.mine && b.seq !== undefined) { b.readBy = others(chat).filter(function (m) { return m.last_read_seq >= b.seq; }).map(function (m) { return m.username; }); }
    });
    return out.filter(function (b) { return b.problem || b.id; });
  }
  function hasMore(id) { return !!(stores[id] && stores[id].more); }
  function deletedCount(id) { return stores[id] ? Object.keys(stores[id].deleted).length : 0; }

  // ---- titles and previews ----------------------------------------------------------------------------------
  async function decodeTitles() {
    if (!M.state.unlocked.length) { return; }
    var changed = false;
    var all = list();
    for (var i = 0; i < all.length; i++) {
      var c = all[i];
      if (c.kind === 'group' && c.meta_ciphertext && titles[c.meta_ciphertext] === undefined) {
        try {
          var keys = [];
          for (var j = 0; j < c.members.length; j++) { var k = await M.senderKey(c.members[j].username); if (k) { keys.push(k.armored); } }
          var r = await C.decryptObject({ armored: c.meta_ciphertext, keys: M.state.unlocked, senderPublics: keys });
          var good = r.object.t === 'meta' && typeof r.object.title === 'string' && r.signature === 'valid';
          titles[c.meta_ciphertext] = good ? r.object.title.slice(0, 80) : 'Group chat';
          details[c.meta_ciphertext] = good ? cleanDetails(r.object) : { description: '', avatar: '' };
          // The roster only counts if an admin of this chat signed it (the signature was checked against the members' keys above).
          var signer = good && c.members.filter(function (m) { return m.username === r.object.by && m.role === 'admin'; })[0];
          rosters[c.meta_ciphertext] = signer && Array.isArray(r.object.roster) ? r.object.roster.slice(0, 500).map(String) : null;
        } catch (e) { titles[c.meta_ciphertext] = 'Group chat'; details[c.meta_ciphertext] = { description: '', avatar: '' }; rosters[c.meta_ciphertext] = null; }
        changed = true;
      }
      var m = c.last_message;
      if (m && m.ciphertext && previews[m.id] === undefined) {
        var ev = await decode(c.id, m);
        var text = '';
        if (ev.payload && ev.payload.t === 'msg') { text = ev.payload.text || (ev.payload.files && ev.payload.files.length ? 'Attachment' : ''); }
        else if (ev.payload) { text = 'Message'; } else if (ev.problem === 'undecryptable') { text = 'Cannot decrypt'; }
        var ownOnion = await M.serverOnion();
        previews[m.id] = (ev.payload && !M.sameAddress(ev.payload.from, m.sender, ownOnion) ? 'Unverified: ' : (ev.payload && M.sameAddress(ev.payload.from, me(), ownOnion) ? 'You: ' : '')) + text.slice(0, 120);
        changed = true;
      }
    }
    if (changed) { emit('chats'); }
  }

  // ---- syncing ----------------------------------------------------------------------------------------------
  function apply(items) {
    var touched = [];
    items.forEach(function (it) {
      var prev = chats[it.id];
      chats[it.id] = it;
      if (!prev || prev.rev !== it.rev) { touched.push(it.id); }
    });
    if (items.length) { emit('chats'); }
    touched.forEach(function (id) {
      if (stores[id] && stores[id].loaded) { loadLatest(id).catch(function () { /* next poll retries */ }); } else { emit('chat', id); }
    });
    decodeTitles().catch(function () { /* titles are cosmetic */ });
  }
  async function refreshAll() {
    var res = await M.request('GET', '/api/chats');
    var seen = {};
    res.items.forEach(function (it) { seen[it.id] = 1; });
    Object.keys(chats).forEach(function (id) { if (!seen[id]) { delete chats[id]; delete stores[id]; emit('gone', id); } });
    apply(res.items);
    poll.cursor = res.cursor; poll.lastFull = Date.now();
    emit('chats');
  }
  async function refreshChat(id) {
    var c = await M.request('GET', '/api/chats/' + id);
    chats[id] = c; emit('chats'); emit('chat', id);
    return c;
  }
  async function start() {
    if (poll.running) { return; }
    var gen = ++poll.gen; poll.running = true;
    var backoff = 3000;
    try { await refreshAll(); } catch (e) { if (e && e.status === 401) { poll.running = false; return; } }
    while (poll.running && poll.gen === gen) {
      try {
        if (Date.now() - poll.lastFull > 60000) { await refreshAll(); }
        var res = await M.request('GET', '/api/chats?wait=25&after=' + encodeURIComponent(poll.cursor || ''));
        if (poll.gen !== gen) { return; }
        poll.cursor = res.cursor; apply(res.items); backoff = 3000;
        if (res.full) { await refreshAll(); }          // a chat vanished (removed from a group): re-read the whole list
      } catch (e) {
        if (poll.gen !== gen) { return; }
        if (e && e.status === 401) { poll.running = false; emit('signedout'); return; }
        await sleep(backoff); backoff = Math.min(backoff * 2, 30000);
      }
    }
  }
  function stop() {
    poll.running = false; poll.gen++; poll.cursor = null;
    chats = {}; stores = {}; titles = {}; details = {}; previews = {}; revokeFiles();
    emit('chats');
  }

  // ---- sending ----------------------------------------------------------------------------------------------
  async function prepare(chatId, opts) {
    var id = await M.identity(), c = chats[chatId];
    var names = c.members.map(function (m) { return m.username; }).filter(function (n) { return n !== me(); });
    if (!names.length) { throw new Error('There is nobody else in this chat any more.'); }
    var pubs = (await M.recipientKeys(names, { accept: opts && opts.acceptKeyChange })).concat([id.publicKey]);
    return { id: id, pubs: pubs };
  }
  function transient(e) { return !e || e.status === undefined || e.status === 502 || e.status === 503 || e.status === 504 || e.name === 'TypeError'; }
  async function postWithRetry(path, body) {
    var delays = [800, 2500, 6000];
    for (var i = 0; ; i++) {
      try { return await M.request('POST', path, body); } catch (e) {
        if (!transient(e) || i >= delays.length) { throw e; }
        await new Promise(function (r) { setTimeout(r, delays[i]); });
      }
    }
  }
  async function post(chatId, kind, fields, opts) {
    opts = opts || {};
    for (var attempt = 0; ; attempt++) {
      var c = chats[chatId];
      if (!c) { throw new Error('This chat no longer exists.'); }
      var prep = await prepare(chatId, opts), blobIds = [], fmeta = [];
      var input = opts.files || [];
      if (input.length > LIMITS.files) { throw new Error('At most ' + LIMITS.files + ' files per message.'); }
      for (var i = 0; i < input.length; i++) {
        var raw = new Uint8Array(await input[i].arrayBuffer());
        if (raw.length > LIMITS.fileBytes) { throw new Error(F.safeName(input[i].name) + ' is larger than ' + Math.round(LIMITS.fileBytes / 1000000 * 10) / 10 + ' MB.'); }
        var cleaned = F.clean(raw);
        if (!cleaned.ok) { throw new Error(F.safeName(input[i].name) + ' looks like an image but could not be cleaned of metadata, so it was not sent.'); }
        var enc = await C.encryptBytes({ signingKey: prep.id.signer, publics: prep.pubs, bytes: cleaned.bytes });
        var up = await M.request('POST', '/api/chats/' + chatId + '/blobs', enc);
        blobIds.push(up.id);
        fmeta.push({ blob: up.id, name: F.safeName(input[i].name), mime: cleaned.mime || 'application/octet-stream', size: cleaned.bytes.length });
      }
      var payload = Object.assign({ v: 1, t: kind, id: uuid4(), chat: await bindId(chatId), from: await myAddress(chatId), ts: Date.now() }, fields);
      if (kind === 'msg') { payload.files = fmeta; }
      var armored = await C.encryptObject({ signingKey: prep.id.signer, publics: prep.pubs, object: payload });
      if (opts.scheduleAt) {
        // Encrypted now to the people who are in the chat now; the server only holds the ciphertext until it is due.
        return postWithRetry('/api/chats/' + chatId + '/scheduled', { ciphertext: armored, members_version: c.members_version,
          ttl_seconds: opts.ttl || undefined, client_id: payload.id, deliver_at: opts.scheduleAt.toISOString() });
      }
      try {
        // The same request (same ciphertext, same client_id) is retried when the network or the service hiccups. The server stores
        // it once, so a retry after a lost response can never create a duplicate message.
        var item = await postWithRetry('/api/chats/' + chatId + '/messages', { ciphertext: armored, members_version: c.members_version, blob_ids: blobIds,
          ttl_seconds: opts.ttl || undefined, client_id: payload.id });
        var s = storeFor(chatId);
        s.events[item.seq] = { seq: item.seq, sender: me(), expiresAt: item.expires_at ? Date.parse(item.expires_at) : null, createdAt: Date.parse(item.created_at),
          blobs: item.blobs || [], payload: payload, signature: 'valid', problem: null, senderVerified: true };
        s.max = Math.max(s.max, item.seq);
        c.last_seq = Math.max(c.last_seq, item.seq); c.my_last_read_seq = c.last_seq;
        emit('chat', chatId); emit('chats');
        if (c.members.some(function (m) { return m.remote; })) { refreshDelivery(chatId); }
        return item;
      } catch (e) {
        if (e && e.status === 409 && e.detail === 'members_changed' && attempt === 0) { await refreshChat(chatId); continue; }   // re-encrypt to the new member set
        throw e;
      }
    }
  }
  function sendText(chatId, text, opts) {
    opts = opts || {};
    if (!text.trim() && !(opts.files && opts.files.length)) { return Promise.reject(new Error('Write a message or attach a file.')); }
    if (text.length > LIMITS.text) { return Promise.reject(new Error('Message is too long.')); }
    return post(chatId, 'msg', { text: text, reply: opts.reply || null }, opts);
  }
  function scheduleText(chatId, text, when, opts) {
    opts = Object.assign({}, opts || {}, { scheduleAt: when });
    if (opts.files && opts.files.length) { return Promise.reject(new Error('Scheduled messages are text only. Remove the attachments or send now.')); }
    return sendText(chatId, text, opts);
  }
  async function listScheduled(chatId) {
    var r = await M.request('GET', '/api/chats/' + chatId + '/scheduled');
    var out = [];
    for (var i = 0; i < r.items.length; i++) {
      var it = r.items[i], text = null;
      if (it.ciphertext) {
        try { text = (await C.decryptObject({ armored: it.ciphertext, keys: M.state.unlocked, senderPublics: [] })).object.text; } catch (e) { text = null; }
      }
      out.push({ id: it.id, deliverAt: Date.parse(it.deliver_at), state: it.state, error: it.error, text: text });
    }
    return out;
  }
  function cancelScheduled(chatId, id) { return M.request('DELETE', '/api/chats/' + chatId + '/scheduled/' + id); }
  function edit(chatId, msgId, text, opts) {
    if (!text.trim() || text.length > LIMITS.text) { return Promise.reject(new Error('Message text is empty or too long.')); }
    return post(chatId, 'edit', { target: msgId, text: text }, opts);
  }
  function react(chatId, msgId, emoji, opts) { return post(chatId, 'react', { target: msgId, emoji: emoji }, opts); }
  async function removeMessage(chatId, seq) {
    await M.request('DELETE', '/api/chats/' + chatId + '/messages/' + seq);
    var s = storeFor(chatId); delete s.events[seq]; s.deleted[seq] = 1;
    emit('chat', chatId);
  }

  // ---- reading state ----------------------------------------------------------------------------------------
  var readTimers = {};
  function markRead(chatId) {
    var c = chats[chatId];
    if (!c || c.last_seq <= (prefs().receipts ? c.my_last_read_seq : (localRead()[chatId] || 0))) { return; }
    var upto = c.last_seq;
    if (!prefs().receipts) { setLocalRead(chatId, upto); emit('chats'); return; }
    c.my_last_read_seq = upto; c.unread = 0; emit('chats');
    clearTimeout(readTimers[chatId]);
    readTimers[chatId] = setTimeout(function () { M.request('POST', '/api/chats/' + chatId + '/read', { upto_seq: upto }).catch(function () { /* retried next time */ }); }, 400);
  }

  // ---- creating and managing chats --------------------------------------------------------------------------
  var AVATAR_MAX = 16000;     // characters of base64 (about 12 KB of JPEG)
  function cleanDetails(o) {
    var d = typeof o.description === 'string' ? o.description.slice(0, 500) : '';
    var a = typeof o.avatar === 'string' && o.avatar.length <= AVATAR_MAX && /^\/9j\/[A-Za-z0-9+\/]*={0,2}$/.test(o.avatar) ? o.avatar : '';   // JPEG only ("/9j/" is FF D8 FF)
    return { description: d, avatar: a };
  }
  function detailsOf(chat) { return (chat && chat.meta_ciphertext && details[chat.meta_ciphertext]) || { description: '', avatar: '' }; }
  function description(chat) { return detailsOf(chat).description; }
  function avatarUrl(chat) {
    var d = detailsOf(chat); if (!d.avatar) { return null; }
    var k = chat.meta_ciphertext;
    if (!avatarUrls[k]) {
      var bin = atob(d.avatar), bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) { bytes[i] = bin.charCodeAt(i); }
      avatarUrls[k] = URL.createObjectURL(new Blob([bytes], { type: 'image/jpeg' }));
    }
    return avatarUrls[k];
  }
  async function metaFor(titleText, names, opts, extra) {
    extra = cleanDetails(extra || {});
    var id = await M.identity();
    var pubs = (await M.recipientKeys(names.filter(function (n) { return n !== me(); }), { accept: opts && opts.acceptKeyChange })).concat([id.publicKey]);
    return C.encryptObject({ signingKey: id.signer, publics: pubs, object: { v: 1, t: 'meta', title: titleText, description: extra.description, avatar: extra.avatar, by: me(), ts: Date.now(), roster: names.slice().sort() } });
  }
  // Members the server lists that the latest admin-signed roster does not contain: a hostile or buggy server added them.
  // Removals never trigger this (the roster can only be older than the list). Groups without a roster are not checked.
  function unexpectedMembers(c) {
    var r = c && c.kind === 'group' ? rosters[c.meta_ciphertext] : null;
    if (!r) { return []; }
    return c.members.map(function (m) { return m.username; }).filter(function (n) { return r.indexOf(n) === -1; });
  }
  async function createDirect(username) {
    await M.identity();
    var c = await M.request('POST', '/api/chats', { kind: 'direct', username: username.trim().toLowerCase() });
    chats[c.id] = c; emit('chats');
    return c;
  }
  async function createGroup(titleText, names, opts, extra) {
    var clean = Array.from(new Set(names.map(function (n) { return n.trim().toLowerCase(); }).filter(Boolean)));
    if (!titleText.trim()) { throw new Error('Give the group a name.'); }
    var meta = await metaFor(titleText.trim().slice(0, 80), clean.concat([me()]), opts, extra);
    var c = await M.request('POST', '/api/chats', { kind: 'group', members: clean, meta_ciphertext: meta });
    chats[c.id] = c; titles[c.meta_ciphertext] = titleText.trim().slice(0, 80); details[c.meta_ciphertext] = cleanDetails(extra || {}); emit('chats');
    return c;
  }
  async function addMembers(chatId, names, opts) {
    var c = await refreshChat(chatId);
    var current = titles[c.meta_ciphertext];
    if (!current) { await decodeTitles(); current = titles[c.meta_ciphertext]; }
    if (!current) { throw new Error('Unlock your key so the group name can be re-encrypted for the new members.'); }
    var clean = names.map(function (n) { return n.trim().toLowerCase(); }).filter(Boolean);
    var all = c.members.map(function (m) { return m.username; }).concat(clean);
    var meta = await metaFor(current, Array.from(new Set(all)), opts, detailsOf(c));
    await M.request('POST', '/api/chats/' + chatId + '/members', { usernames: clean, members_version: c.members_version, meta_ciphertext: meta });
    return refreshChat(chatId);
  }
  async function updateDetails(chatId, change, opts) {
    for (var attempt = 0; ; attempt++) {
      var c = await refreshChat(chatId);
      if (titles[c.meta_ciphertext] === undefined) { await decodeTitles(); }
      var title0 = change.title !== undefined ? String(change.title || '').trim().slice(0, 80) : titles[c.meta_ciphertext];
      if (!title0) { throw new Error('Give the group a name.'); }
      var cur = detailsOf(c);
      var extra = { description: change.description !== undefined ? String(change.description).trim() : cur.description, avatar: change.avatar !== undefined ? change.avatar : cur.avatar };
      if (extra.avatar && cleanDetails(extra).avatar === '') { throw new Error('That picture is not usable.'); }
      var meta = await metaFor(title0, c.members.map(function (m) { return m.username; }), opts, extra);
      try {
        await M.request('PUT', '/api/chats/' + chatId + '/meta', { meta_ciphertext: meta, members_version: c.members_version });
        titles[meta] = title0; details[meta] = cleanDetails(extra);
        var fresh = await refreshChat(chatId);
        await decodeTitles();           // the server may return the ciphertext in a normalised form; read it now so the page shows the new details at once
        emit('chats');
        return fresh;
      } catch (e) {
        if (e && e.status === 409 && e.detail === 'members_changed' && attempt === 0) { continue; }   // someone joined meanwhile: re-encrypt
        throw e;
      }
    }
  }
  function rename(chatId, newTitle, opts) { return updateDetails(chatId, { title: newTitle }, opts); }
  // A picture is scaled to 96x96 and re-encoded as JPEG in the browser, which also drops all metadata, then sent inside the encrypted group details.
  async function pictureFromFile(file) {
    if (!file || !/^image\/(png|jpeg|gif|webp)$/.test(file.type)) { throw new Error('Choose a PNG, JPEG, GIF or WebP picture.'); }
    var bmp = await createImageBitmap(file);
    var cv = document.createElement('canvas'); cv.width = cv.height = 96;
    var ctx = cv.getContext('2d'), side = Math.min(bmp.width, bmp.height);
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, 96, 96);
    ctx.drawImage(bmp, (bmp.width - side) / 2, (bmp.height - side) / 2, side, side, 0, 0, 96, 96);
    var blob = await new Promise(function (res) { cv.toBlob(res, 'image/jpeg', 0.8); });
    var bytes = new Uint8Array(await blob.arrayBuffer()), bin = '';
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    var b64 = btoa(bin);
    if (b64.length > AVATAR_MAX) { throw new Error('That picture is too detailed. Try a simpler one.'); }
    return b64;
  }
  async function setSendPolicy(chatId, value) {
    await M.request('PUT', '/api/chats/' + chatId + '/policy', { send_policy: value });
    return refreshChat(chatId);
  }
  async function inviteMember(chatId, username, opts) {
    var name = String(username || '').trim().toLowerCase();
    if (!name) { throw new Error('Enter a username.'); }
    for (var attempt = 0; ; attempt++) {
      var c = await refreshChat(chatId);
      if (titles[c.meta_ciphertext] === undefined) { await decodeTitles(); }
      var current = titles[c.meta_ciphertext];
      if (!current) { throw new Error('Unlock your key so the group details can be prepared for the invitee.'); }
      var all = c.members.map(function (m) { return m.username; }).concat([name]);
      var meta = await metaFor(current, Array.from(new Set(all)), opts, detailsOf(c));
      try { return await M.request('POST', '/api/chats/' + chatId + '/invites', { username: name, members_version: c.members_version, meta_ciphertext: meta }); }
      catch (e) { if (e && e.status === 409 && e.detail === 'members_changed' && attempt === 0) { continue; } throw e; }
    }
  }
  function listInvites() { return M.request('GET', '/api/chats/invites'); }
  function chatInvites(chatId) { return M.request('GET', '/api/chats/' + chatId + '/invites'); }
  function cancelInvite(chatId, id) { return M.request('DELETE', '/api/chats/' + chatId + '/invites/' + id); }
  async function acceptInvite(id) { var r = await M.request('POST', '/api/chats/invites/' + id + '/accept', {}); await refreshAll(); return r.chat_id; }
  function declineInvite(id) { return M.request('DELETE', '/api/chats/invites/' + id); }
  function setInvitesOnly(on) { return M.request('PUT', '/api/chats/invites-only', { invites_only: !!on }); }
  async function setRole(chatId, username, role) {
    await M.request('PUT', '/api/chats/' + chatId + '/members/' + encodeURIComponent(username) + '/role', { role: role });
    return refreshChat(chatId);
  }
  async function removeMember(chatId, username) {
    var c = await refreshChat(chatId);
    await M.request('DELETE', '/api/chats/' + chatId + '/members/' + encodeURIComponent(username) + (username === me() ? '' : '?members_version=' + c.members_version));
    if (username === me()) { delete chats[chatId]; delete stores[chatId]; emit('gone', chatId); emit('chats'); return null; }
    return refreshChat(chatId);
  }
  async function setTtl(chatId, seconds) {
    await M.request('PUT', '/api/chats/' + chatId + '/ttl', { ttl_seconds: seconds || null });
    return refreshChat(chatId);
  }
  async function hide(chatId) {
    await M.request('POST', '/api/chats/' + chatId + '/hide');
    delete chats[chatId]; delete stores[chatId]; emit('gone', chatId); emit('chats');
  }

  // ---- files --------------------------------------------------------------------------------------------------
  async function fileURL(chatId, bubble, f) {
    if (files[f.blob]) { return files[f.blob]; }
    var data = await M.requestBytes('/api/chats/' + chatId + '/blobs/' + f.blob);
    var sk = await M.senderKey(bubble.from);
    var dec = await C.decryptBytes({ data: data, keys: M.state.unlocked, senderPublics: sk ? [sk.armored] : [] });
    var sniffed = F.sniff(dec.bytes);
    var previewable = !!(sniffed && F.PREVIEW[sniffed]);
    // The browser is only told a type when WE recognise the bytes as a safe image; everything else is opaque data.
    var blob = new Blob([dec.bytes], { type: previewable ? sniffed : 'application/octet-stream' });
    files[f.blob] = { url: URL.createObjectURL(blob), signature: dec.signature, previewable: previewable, size: dec.bytes.length };
    return files[f.blob];
  }
  function revokeFiles() {
    Object.keys(files).forEach(function (k) { try { URL.revokeObjectURL(files[k].url); } catch (e) { /* ignore */ } });
    files = {};
    Object.keys(avatarUrls).forEach(function (k) { try { URL.revokeObjectURL(avatarUrls[k]); } catch (e) { /* ignore */ } });
    avatarUrls = {};
  }

  M.onChange(function () {
    if (!M.state.username) { return; }
    if (M.state.unlocked.length) { redecode().then(decodeTitles).catch(function () { /* cosmetic */ }); }
    else { revokeFiles(); titles = {}; details = {}; previews = {}; Object.keys(stores).forEach(function (k) { delete stores[k]; }); emit('chats'); emit('locked'); }
  });

  root.TorChat = {
    EMOJI: EMOJI, TTL_LABELS: TTL_LABELS, LIMITS: LIMITS, newId: uuid4,
    onChange: function (f) { listeners.push(f); return function () { listeners = listeners.filter(function (x) { return x !== f; }); }; },
    start: start, stop: stop, refreshAll: refreshAll, refreshChat: refreshChat,
    list: list, get: get, title: title, description: description, avatarUrl: avatarUrl, updateDetails: updateDetails, pictureFromFile: pictureFromFile, setSendPolicy: setSendPolicy,
    inviteMember: inviteMember, listInvites: listInvites, chatInvites: chatInvites, cancelInvite: cancelInvite, acceptInvite: acceptInvite, declineInvite: declineInvite, setInvitesOnly: setInvitesOnly, unexpectedMembers: unexpectedMembers, others: others, unread: unread, unreadTotal: unreadTotal, preview: preview, ttlLabel: ttlLabel,
    prefs: prefs, setPref: setPref, flag: flag, setFlag: setFlag,
    loadLatest: loadLatest, loadOlder: loadOlder, timeline: timeline, hasMore: hasMore, deletedCount: deletedCount,
    sendText: sendText, scheduleText: scheduleText, listScheduled: listScheduled, cancelScheduled: cancelScheduled, edit: edit, react: react, removeMessage: removeMessage, markRead: markRead,
    createDirect: createDirect, createGroup: createGroup, addMembers: addMembers, removeMember: removeMember, rename: rename, setRole: setRole, setTtl: setTtl, hide: hide,
    fileURL: fileURL, cachedFile: function (blobId) { return !!files[blobId]; },
  };
})(typeof globalThis !== 'undefined' ? globalThis : window);
