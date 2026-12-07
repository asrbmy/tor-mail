/*
 * Federated-group roster statements (design: docs/FEDERATED_GROUPS_DESIGN.md, sections 3, 4 and 6). PURE LOGIC, NOT YET USED BY THE APP.
 *
 * A group's membership is a chain of statements. Each one lists the members and is signed (in an admin's browser) by an admin of the PREVIOUS
 * statement. This file checks the rules; the signature itself is made and verified by OpenPGP.js through crypto.js, which reports 'valid' or not.
 * Nothing here invents cryptography: it canonicalises JSON, hashes with SHA-256 (WebCrypto) and compares.
 *
 * Statement: { v:1, group_id (32 hex), epoch (>=1), prev ('' or 64 hex), by (address of the signing admin), created (ms),
 *              members: [ { address: 'name@<56 chars>.onion', fingerprint (40 or 64 hex, upper), role: 'admin'|'member' } ] }
 */
(function (root) {
  'use strict';
  var GID_RE = /^[0-9a-f]{32}$/, HASH_RE = /^[0-9a-f]{64}$/;
  var ADDR_RE = /^[a-z0-9][a-z0-9._-]{0,63}@[a-z2-7]{56}\.onion$/;
  var FPR_RE = /^(?:[0-9A-F]{40}|[0-9A-F]{64})$/;
  var MAX_MEMBERS = 50, MAX_SERVERS = 8;

  function RosterError(code) { var e = new Error(code); e.name = 'RosterError'; e.code = code; return e; }

  // JSON with sorted keys and no whitespace: the same statement always hashes the same.
  function canonical(v) {
    if (v === null || typeof v !== 'object') { return JSON.stringify(v); }
    if (Array.isArray(v)) { return '[' + v.map(canonical).join(',') + ']'; }
    return '{' + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ':' + canonical(v[k]); }).join(',') + '}';
  }
  async function hashOf(stmt) {
    var d = await root.crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(stmt)));
    return Array.prototype.map.call(new Uint8Array(d), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }

  function serverOf(address) { return address.slice(address.indexOf('@') + 1); }
  function servers(stmt) { var s = {}; stmt.members.forEach(function (m) { s[serverOf(m.address)] = 1; }); return Object.keys(s).sort(); }

  // Shape and limits only (no chain, no signature).
  function validate(s) {
    if (!s || typeof s !== 'object' || Array.isArray(s) || s.v !== 1) { throw RosterError('bad_version'); }
    if (typeof s.group_id !== 'string' || !GID_RE.test(s.group_id)) { throw RosterError('bad_group_id'); }
    if (!Number.isInteger(s.epoch) || s.epoch < 1 || s.epoch > 1e9) { throw RosterError('bad_epoch'); }
    if (typeof s.prev !== 'string' || (s.epoch === 1 ? s.prev !== '' : !HASH_RE.test(s.prev))) { throw RosterError('bad_prev'); }
    if (typeof s.by !== 'string' || !ADDR_RE.test(s.by)) { throw RosterError('bad_signer'); }
    if (!Number.isFinite(s.created)) { throw RosterError('bad_time'); }
    if (!Array.isArray(s.members) || s.members.length < 1 || s.members.length > MAX_MEMBERS) { throw RosterError('bad_member_count'); }
    var seen = {}, admins = 0;
    s.members.forEach(function (m) {
      if (!m || typeof m !== 'object' || !ADDR_RE.test(m.address || '') || !FPR_RE.test(m.fingerprint || '') || (m.role !== 'admin' && m.role !== 'member')) { throw RosterError('bad_member'); }
      if (Object.keys(m).length !== 3) { throw RosterError('bad_member'); }
      if (seen[m.address]) { throw RosterError('duplicate_member'); }
      seen[m.address] = 1;
      if (m.role === 'admin') { admins++; }
    });
    if (!admins) { throw RosterError('no_admin'); }
    if (servers(s).length > MAX_SERVERS) { throw RosterError('too_many_servers'); }
    var keys = Object.keys(s).sort().join(',');
    if (keys !== 'by,created,epoch,group_id,members,prev,v') { throw RosterError('unknown_fields'); }
    return s;
  }

  function newGroupId() { var b = new Uint8Array(16); root.crypto.getRandomValues(b); return Array.prototype.map.call(b, function (x) { return ('0' + x.toString(16)).slice(-2); }).join(''); }

  // Builds the next statement. `prev` is { stmt, hash } or null for epoch 1. Members are sorted so equal rosters are byte-identical.
  function build(args) {
    var prev = args.prev || null;
    var s = { v: 1, group_id: prev ? prev.stmt.group_id : args.group_id, epoch: prev ? prev.stmt.epoch + 1 : 1, prev: prev ? prev.hash : '',
              by: args.by, created: args.created === undefined ? Date.now() : args.created,
              members: args.members.map(function (m) { return { address: m.address, fingerprint: String(m.fingerprint).toUpperCase(), role: m.role }; })
                .sort(function (a, b) { return a.address < b.address ? -1 : 1; }) };
    return validate(s);
  }

  function roleIn(stmt, address) { var m = stmt.members.filter(function (x) { return x.address === address; })[0]; return m ? m.role : null; }

  // Checks one link of the chain. args: { prev: {stmt, hash} | null, stmt, signature } where `signature` is crypto.js's verdict on the
  // signature made by `stmt.by` ('valid' only is accepted). Returns { stmt, hash } to use as the next `prev`.
  async function verifyNext(args) {
    var s = validate(args.stmt), prev = args.prev || null;
    if (args.signature !== 'valid') { throw RosterError('bad_signature'); }
    if (!prev) {
      if (s.epoch !== 1) { throw RosterError('missing_history'); }
      if (roleIn(s, s.by) !== 'admin') { throw RosterError('signer_not_admin'); }          // the creator lists themselves as admin
    } else {
      if (s.group_id !== prev.stmt.group_id) { throw RosterError('wrong_group'); }
      if (s.epoch !== prev.stmt.epoch + 1) { throw RosterError(s.epoch <= prev.stmt.epoch ? 'replayed_epoch' : 'skipped_epoch'); }
      if (s.prev !== prev.hash || prev.hash !== await hashOf(prev.stmt)) { throw RosterError('wrong_prev'); }
      if (roleIn(prev.stmt, s.by) !== 'admin') { throw RosterError('signer_not_admin'); }  // must have been an admin BEFORE this change
    }
    return { stmt: s, hash: await hashOf(s) };
  }

  // Applies several links in order from `start` (null when we know nothing yet). Each item: { stmt, signature }.
  async function verifyChain(start, items) {
    var cur = start || null;
    for (var i = 0; i < items.length; i++) { cur = await verifyNext({ prev: cur, stmt: items[i].stmt, signature: items[i].signature }); }
    return cur;
  }

  // What this client last saw for a group: { epoch, hash } (kept in the encrypted per-user document). Used for newly verified heads.
  // 'same' / 'advance' are fine; going back or two different statements at one epoch are not.
  function pinCheck(pin, head) {
    if (!pin) { return 'first_use'; }
    if (head.epoch < pin.epoch) { throw RosterError('rollback'); }
    if (head.epoch === pin.epoch) { if (head.hash !== pin.hash) { throw RosterError('fork'); } return 'same'; }
    return 'advance';
  }
  // Two heads seen in message bodies or from servers: a split group shows up as one epoch with two hashes.
  function compareHeads(a, b) {
    if (a.epoch === b.epoch && a.hash !== b.hash) { throw RosterError('fork'); }
    return a.epoch === b.epoch ? 0 : (a.epoch < b.epoch ? -1 : 1);
  }
  function binding(groupId, epoch) {
    if (!GID_RE.test(groupId) || !Number.isInteger(epoch) || epoch < 1) { throw RosterError('bad_binding'); }
    return 'fedgroup:' + groupId + ':' + epoch;
  }

  var api = { MAX_MEMBERS: MAX_MEMBERS, MAX_SERVERS: MAX_SERVERS, RosterError: RosterError, canonical: canonical, hashOf: hashOf, validate: validate, newGroupId: newGroupId,
              build: build, verifyNext: verifyNext, verifyChain: verifyChain, pinCheck: pinCheck, compareHeads: compareHeads, binding: binding, servers: servers, roleIn: roleIn };
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
  root.TorRoster = api;
})(typeof globalThis !== 'undefined' ? globalThis : window);
