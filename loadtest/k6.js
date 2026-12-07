// k6 scenario for Tor-Mail. WRITTEN, NOT RUN: no numbers come from this file.
//
//   python -m scripts.loadgen_accounts --base http://127.0.0.1:8000 --pairs 50 --out loadtest/accounts.json
//   k6 run -e BASE=http://127.0.0.1:8000 loadtest/k6.js
//
// Each virtual user logs in as a prepared account, then lists chats, sends opaque ciphertext-shaped messages to its peer,
// long-polls and fetches new messages, like the web client. API only: no browser, no OpenPGP cost, no Tor latency.
// Run against a TEST server with raised rate limits (see scripts/loadtest.py).
import http from 'k6/http';
import { check, sleep } from 'k6';
import { SharedArray } from 'k6/data';

const accounts = new SharedArray('accounts', () => JSON.parse(open('./accounts.json')));
const BASE = __ENV.BASE || 'http://127.0.0.1:8000';
const CT = (s) => `-----BEGIN PGP MESSAGE-----\n\n${s}\n-----END PGP MESSAGE-----`;

export const options = {
  scenarios: { chat: { executor: 'ramping-vus', startVUs: 0, stages: [
    { duration: '30s', target: Number(__ENV.VUS || 50) }, { duration: '2m', target: Number(__ENV.VUS || 50) }, { duration: '20s', target: 0 } ] } },
  // Thresholds are placeholders to make a run pass or fail visibly; they are not claims about what the server achieves.
  thresholds: { http_req_failed: ['rate<0.01'], 'http_req_duration{name:send}': ['p(95)<1000'] },
};

export function setup() { return null; }

let state = null;
export default function () {
  if (!state) {
    const acct = accounts[(__VU - 1) % accounts.length];
    const r = http.post(`${BASE}/api/auth/login`, JSON.stringify({ username: acct.username, password: acct.password }),
      { headers: { 'Content-Type': 'application/json' }, tags: { name: 'login' } });
    if (!check(r, { 'login 200': (x) => x.status === 200 })) { sleep(5); return; }
    const csrf = r.json('csrf_token');
    const chats = http.get(`${BASE}/api/chats`, { tags: { name: 'list_chats' } }).json('items');
    const chat = chats.find((c) => c.members.some((m) => m.username === acct.peer));
    if (!chat) { sleep(5); return; }
    state = { csrf, chat, cursor: null, last: chat.last_seq };
  }
  const headers = { 'Content-Type': 'application/json', 'X-CSRF-Token': state.csrf };
  const id = `${__VU}-${__ITER}-${Date.now()}`;
  http.post(`${BASE}/api/chats/${state.chat.id}/messages`, JSON.stringify({
    ciphertext: CT(id), members_version: state.chat.members_version, blob_ids: [], client_id: id }), { headers, tags: { name: 'send' } });
  const q = `${BASE}/api/chats?wait=5` + (state.cursor ? `&after=${state.cursor}` : '');
  const lp = http.get(q, { tags: { name: 'longpoll' } });
  if (lp.status === 200) { state.cursor = lp.json('cursor') || state.cursor; }
  const m = http.get(`${BASE}/api/chats/${state.chat.id}/messages?after_seq=${state.last}&limit=100`, { tags: { name: 'fetch_messages' } });
  if (m.status === 200) { const items = m.json('items'); if (items.length) { state.last = items[items.length - 1].seq; } }
  http.get(`${BASE}/api/chats`, { tags: { name: 'list_chats' } });
  sleep(1);
}
