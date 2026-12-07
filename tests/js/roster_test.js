// Roster statements with REAL OpenPGP signing/encryption (vendored OpenPGP.js through crypto.js). Run by tests/test_roster_js.py.
const vm = require('vm'), fs = require('fs'), path = require('path'), assert = require('assert');
const root = path.join(__dirname, '..', '..', 'app', 'static');
vm.runInThisContext(fs.readFileSync(path.join(root, 'vendor', 'openpgp.min.js'), 'utf8'));
require(path.join(root, 'js', 'crypto.js'));
const C = globalThis.TorMailCrypto;
const R = require(path.join(root, 'js', 'roster.js'));
const pgp = globalThis.openpgp;

const SRV = 'a'.repeat(56) + '.onion', SRV2 = 'b'.repeat(56) + '.onion';
const addr = (n, s = SRV) => `${n}@${s}`;

async function person(name, server) {
  const { privateKey, publicKey } = await pgp.generateKey({ userIDs: [{ name }], format: 'armored' });
  const priv = await pgp.readPrivateKey({ armoredKey: privateKey });
  return { name, address: addr(name, server), priv, pub: publicKey, fpr: priv.getFingerprint().toUpperCase() };
}
const member = (p, role = 'member') => ({ address: p.address, fingerprint: p.fpr, role });

// Signs and encrypts a statement to its members the way the app will, then checks it as a receiver does.
async function publish(stmt, signer, receivers) {
  return C.encryptObject({ signingKey: signer.priv, publics: receivers.map((r) => r.pub), object: stmt });
}
async function receive(armored, receiver, signerPub, prev) {
  const res = await C.decryptObject({ armored, keys: [receiver.priv], senderPublics: [signerPub] });
  return R.verifyNext({ prev, stmt: res.object, signature: res.signature });
}
async function rejects(promise, code) {
  try { await promise; } catch (e) { assert.strictEqual(e.code || e.message, code, `expected ${code}, got ${e.code || e.message}`); return; }
  assert.fail('expected rejection ' + code);
}

(async () => {
  const [alice, bob, carol, mallory] = await Promise.all([person('alice'), person('bobby'), person('carol', SRV2), person('mallory', SRV2)]);
  const gid = R.newGroupId();
  assert.match(gid, /^[0-9a-f]{32}$/);

  // epoch 1, signed by the creator, encrypted to the members; every member verifies it with the creator's key
  const s1 = R.build({ group_id: gid, by: alice.address, members: [member(alice, 'admin'), member(bob), member(carol)] });
  const a1 = await publish(s1, alice, [alice, bob, carol]);
  const h1 = await receive(a1, bob, alice.pub, null);
  assert.strictEqual(h1.hash, await R.hashOf(s1));
  assert.deepStrictEqual(R.servers(s1), [SRV, SRV2].sort());
  await receive(a1, carol, alice.pub, null);
  await rejects(C.decryptObject({ armored: a1, keys: [mallory.priv], senderPublics: [] }), 'Cannot decrypt: not encrypted to your key, or the data is damaged');   // a non-member reads nothing

  // epoch 2: the admin removes carol; the new statement is NOT encrypted to carol
  const s2 = R.build({ prev: h1, by: alice.address, members: [member(alice, 'admin'), member(bob)] });
  const a2 = await publish(s2, alice, [alice, bob]);
  const h2 = await receive(a2, bob, alice.pub, h1);
  await rejects(C.decryptObject({ armored: a2, keys: [carol.priv], senderPublics: [] }), 'Cannot decrypt: not encrypted to your key, or the data is damaged');
  assert.strictEqual(h2.stmt.epoch, 2);
  assert.strictEqual(R.binding(gid, 2), `fedgroup:${gid}:2`);

  // forged: mallory signs a statement; receivers check against the admin's key and see an invalid signature
  const forged = R.build({ prev: h2, by: alice.address, members: [member(alice, 'admin'), member(bob), member(mallory)] });
  await rejects(receive(await publish(forged, mallory, [alice, bob, mallory]), bob, alice.pub, h2), 'bad_signature');
  // a validly signed statement by a NON-admin member (bob) is refused: only an admin of the previous epoch may change membership
  const byBob = R.build({ prev: h2, by: bob.address, members: [member(alice, 'admin'), member(bob, 'admin'), member(mallory)] });
  await rejects(receive(await publish(byBob, bob, [alice, bob, mallory]), alice, bob.pub, h2), 'signer_not_admin');
  // the signature is bound to the claimed signer: bob signs but the statement says alice
  const lie = R.build({ prev: h2, by: alice.address, members: [member(alice, 'admin'), member(bob), member(mallory)] });
  await rejects(receive(await publish(lie, bob, [alice, bob, mallory]), alice, alice.pub, h2), 'bad_signature');

  // chain rules (signature verdict given directly: these are structure checks)
  const ok = 'valid';
  await rejects(R.verifyNext({ prev: h2, stmt: s2, signature: ok }), 'replayed_epoch');                  // an old statement replayed
  await rejects(R.verifyNext({ prev: h1, stmt: R.build({ prev: h2, by: alice.address, members: [member(alice, 'admin')] }), signature: ok }), 'skipped_epoch');
  await rejects(R.verifyNext({ prev: h2, stmt: { ...R.build({ prev: h2, by: alice.address, members: [member(alice, 'admin')] }), prev: 'f'.repeat(64) }, signature: ok }), 'wrong_prev');
  const otherGroup = R.build({ group_id: R.newGroupId(), by: alice.address, members: [member(alice, 'admin')] });
  await rejects(R.verifyNext({ prev: h2, stmt: { ...otherGroup, epoch: 3, prev: h2.hash }, signature: ok }), 'wrong_group');
  await rejects(R.verifyNext({ prev: null, stmt: s2, signature: ok }), 'missing_history');
  await rejects(R.verifyNext({ prev: null, stmt: R.build({ group_id: gid, by: bob.address, members: [member(alice, 'admin'), member(bob)] }), signature: ok }), 'signer_not_admin');
  // a tampered earlier statement (hash no longer matches what the next one points to)
  await rejects(R.verifyNext({ prev: { stmt: { ...s2, created: s2.created + 1 }, hash: h2.hash }, stmt: R.build({ prev: h2, by: alice.address, members: [member(alice, 'admin')] }), signature: ok }), 'wrong_prev');
  // the signer may leave in the same change only if an admin remains; a roster without admin is refused
  assert.throws(() => R.build({ prev: h2, by: alice.address, members: [member(bob)] }), (e) => e.code === 'no_admin');
  // chains verify in order from nothing
  const chain = await R.verifyChain(null, [{ stmt: s1, signature: ok }, { stmt: s2, signature: ok }]);
  assert.strictEqual(chain.hash, h2.hash);

  // shape and limits
  assert.throws(() => R.build({ group_id: gid, by: alice.address, members: [member(alice, 'admin'), member(alice)] }), (e) => e.code === 'duplicate_member');
  assert.throws(() => R.build({ group_id: gid, by: alice.address, members: [{ address: 'x@example.com', fingerprint: alice.fpr, role: 'admin' }] }), (e) => e.code === 'bad_member');
  assert.throws(() => R.build({ group_id: gid, by: alice.address, members: [{ ...member(alice, 'admin'), role: 'owner' }] }), (e) => e.code === 'bad_member');
  assert.throws(() => R.validate({ ...s1, extra: 1 }), (e) => e.code === 'unknown_fields');
  assert.throws(() => R.validate({ ...s1, group_id: 'XYZ' }), (e) => e.code === 'bad_group_id');
  const many = Array.from({ length: 51 }, (_, i) => ({ address: addr('user' + String(i).padStart(3, '0')), fingerprint: alice.fpr, role: i ? 'member' : 'admin' }));
  assert.throws(() => R.build({ group_id: gid, by: many[0].address, members: many }), (e) => e.code === 'bad_member_count');
  const nine = Array.from({ length: 9 }, (_, i) => ({ address: addr('user' + i, String.fromCharCode(97 + i).repeat(56) + '.onion'), fingerprint: alice.fpr, role: i ? 'member' : 'admin' }));
  assert.throws(() => R.build({ group_id: gid, by: nine[0].address, members: nine }), (e) => e.code === 'too_many_servers');
  // equal rosters in any order are byte-identical (so the hash is stable)
  const x = R.build({ group_id: gid, by: alice.address, created: 5, members: [member(bob), member(alice, 'admin')] });
  const y = R.build({ group_id: gid, by: alice.address, created: 5, members: [member(alice, 'admin'), member(bob)] });
  assert.strictEqual(await R.hashOf(x), await R.hashOf(y));

  // rollback and fork detection against what this client saw before
  const pin = { epoch: 2, hash: h2.hash };
  assert.strictEqual(R.pinCheck(null, { epoch: 1, hash: h1.hash }), 'first_use');
  assert.strictEqual(R.pinCheck(pin, { epoch: 2, hash: h2.hash }), 'same');
  assert.strictEqual(R.pinCheck(pin, { epoch: 3, hash: 'c'.repeat(64) }), 'advance');
  assert.throws(() => R.pinCheck(pin, { epoch: 1, hash: h1.hash }), (e) => e.code === 'rollback');
  assert.throws(() => R.pinCheck(pin, { epoch: 2, hash: 'd'.repeat(64) }), (e) => e.code === 'fork');
  assert.strictEqual(R.compareHeads({ epoch: 2, hash: 'a' }, { epoch: 3, hash: 'b' }), -1);
  assert.throws(() => R.compareHeads({ epoch: 2, hash: 'a' }, { epoch: 2, hash: 'b' }), (e) => e.code === 'fork');
  // a split by a dishonest home server: two valid statements at the same epoch with the same prev, different members
  const fork = R.build({ prev: h1, by: alice.address, members: [member(alice, 'admin'), member(carol)] });
  const hf = await R.verifyNext({ prev: h1, stmt: fork, signature: ok });
  assert.throws(() => R.compareHeads({ epoch: 2, hash: h2.hash }, { epoch: 2, hash: hf.hash }), (e) => e.code === 'fork');
  assert.throws(() => R.binding('nope', 1), (e) => e.code === 'bad_binding');
  console.log('roster ok');
})().catch((e) => { console.error(e); process.exit(1); });
