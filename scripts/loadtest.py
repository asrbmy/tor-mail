"""Load test for a running Tor-Mail server. Measures; it does not tune and it does not guess.

    python -m scripts.loadtest --base http://127.0.0.1:8000 --pairs 50 --duration 60 --rate 1.0

Every pair is two registered accounts in a direct chat. The sender posts opaque ciphertext-shaped messages at --rate per
second; the receiver long-polls exactly like the web client and fetches new messages. Reported: request latency
percentiles, error counts, and end-to-end delivery latency (send start -> receiver has it) with a loss/duplicate check.

Start the server with raised rate limits for the run (the production limits exist to stop abuse and would be what you
measure otherwise), e.g. TORMAIL_CHAT_SEND_PER_MINUTE=100000 TORMAIL_LOGIN_GLOBAL_PER_MINUTE=100000
TORMAIL_REGISTER_GLOBAL_PER_HOUR=100000 TORMAIL_POW_DIFFICULTY_BITS=10. Registration uses the server's real Argon2 settings.

Not measured: Tor circuit latency (adds hundreds of ms to seconds per request on a real onion service), browser-side OpenPGP
cost, and multi-instance behaviour (long-poll wake-ups are in-process, so run one app instance)."""
import argparse
import asyncio
import json
import statistics
import sys
import time
import uuid

import httpx

from app.security import pow as powmod

PW = "correct horse 7 battery"
CT = "-----BEGIN PGP MESSAGE-----\n\n{}\n-----END PGP MESSAGE-----"


def pct(values, p):
    if not values:
        return None
    s = sorted(values)
    return round(s[min(len(s) - 1, int(len(s) * p / 100))] * 1000, 1)


class Stats:
    def __init__(self):
        self.lat: dict[str, list[float]] = {}
        self.err: dict[str, int] = {}
        self.codes: dict[int, int] = {}

    def ok(self, name, dt):
        self.lat.setdefault(name, []).append(dt)

    def bad(self, name, status):
        self.err[name] = self.err.get(name, 0) + 1
        self.codes[status] = self.codes.get(status, 0) + 1


async def timed(st, name, coro):
    t0 = time.perf_counter()
    try:
        r = await coro
    except httpx.HTTPError:
        st.bad(name, 0)
        return None
    if r.status_code >= 400:
        st.bad(name, r.status_code)
        return r
    st.ok(name, time.perf_counter() - t0)
    return r


async def make_user(base, st, name, sem):
    c = httpx.AsyncClient(base_url=base, timeout=60, limits=httpx.Limits(max_connections=4))
    async with sem:
        ch = (await c.get("/api/auth/pow-challenge")).json()["challenge"]
        nonce = await asyncio.to_thread(powmod.solve, ch)
        r = await timed(st, "register", c.post("/api/auth/register", json={"username": name, "password": PW, "pow_challenge": ch, "pow_nonce": nonce}))
        if r is None or r.status_code >= 400:
            raise SystemExit(f"setup failed: register {name}: {getattr(r, 'status_code', 'no response')} {getattr(r, 'text', '')[:120]}")
        h = {"X-CSRF-Token": r.json()["csrf_token"]}
        pub = f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{name}\n-----END PGP PUBLIC KEY BLOCK-----"
        k = await c.put("/api/keys/me", headers=h, json={"public_key": pub, "fingerprint": (name.encode().hex().upper() * 40)[:40]})
        if k.status_code >= 400:
            raise SystemExit(f"setup failed: key upload {k.status_code}")
    return c, h


async def sender(st, c, h, chat, deadline, rate, sent):
    mv, i = chat["members_version"], 0
    while time.monotonic() < deadline:
        cid = str(uuid.uuid4())
        t0 = time.perf_counter()
        r = await timed(st, "send", c.post(f"/api/chats/{chat['id']}/messages", headers=h, json={"ciphertext": CT.format(cid), "members_version": mv, "blob_ids": [], "client_id": cid}))
        if r is not None and r.status_code == 201:
            sent[r.json()["seq"]] = t0
        i += 1
        await asyncio.sleep(max(0, 1 / rate - (time.perf_counter() - t0)))


async def receiver(st, c, chat_id, deadline, sent, seen, dup):
    cursor, last = None, 0
    while time.monotonic() < deadline + 3:
        q = "/api/chats?wait=5" + (f"&after={cursor}" if cursor else "")
        r = await timed(st, "longpoll(<=5s)", c.get(q))
        if r is None or r.status_code >= 400:
            await asyncio.sleep(0.5)
            continue
        cursor = r.json().get("cursor", cursor)
        m = await timed(st, "fetch_messages", c.get(f"/api/chats/{chat_id}/messages?after_seq={last}&limit=100"))
        if m is None or m.status_code >= 400:
            continue
        now = time.perf_counter()
        for it in m.json()["items"]:
            if it["seq"] in seen:
                dup.append(it["seq"])
            elif it["seq"] in sent:
                seen[it["seq"]] = now - sent[it["seq"]]
            last = max(last, it["seq"])


async def browse(st, c, deadline):
    while time.monotonic() < deadline:
        await timed(st, "list_chats", c.get("/api/chats"))
        await timed(st, "list_inbox", c.get("/api/mailbox/inbox"))
        await asyncio.sleep(2)


async def main_async(a):
    st = Stats()
    run_id = uuid.uuid4().hex[:6]
    sem = asyncio.Semaphore(a.setup_concurrency)
    t0 = time.perf_counter()
    users = await asyncio.gather(*[make_user(a.base, st, f"lt{run_id}{i:04d}", sem) for i in range(a.pairs * 2)])
    setup_s = time.perf_counter() - t0
    chats = []
    for i in range(a.pairs):
        (c, h), (_, _) = users[2 * i], users[2 * i + 1]
        r = await c.post("/api/chats", headers=h, json={"kind": "direct", "username": f"lt{run_id}{2 * i + 1:04d}"})
        if r.status_code != 201:
            raise SystemExit(f"setup failed: create chat {r.status_code} {r.text[:100]}")
        chats.append(r.json())
    deadline = time.monotonic() + a.duration
    sent = [dict() for _ in chats]
    seen = [dict() for _ in chats]
    dups: list[int] = []
    tasks = []
    t_run = time.perf_counter()
    for i, chat in enumerate(chats):
        (sc, sh), (rc, _) = users[2 * i], users[2 * i + 1]
        tasks += [sender(st, sc, sh, chat, deadline, a.rate, sent[i]), receiver(st, rc, chat["id"], deadline, sent[i], seen[i], dups), browse(st, rc, deadline)]
    await asyncio.gather(*tasks)
    wall = time.perf_counter() - t_run
    for c, _ in users:
        await c.aclose()
    total_sent = sum(len(s) for s in sent)
    delivered = [d for s in seen for d in s.values()]
    report = {
        "config": {"pairs": a.pairs, "accounts": a.pairs * 2, "duration_s": a.duration, "send_rate_per_sender_per_s": a.rate},
        "setup": {"accounts_registered": a.pairs * 2, "seconds": round(setup_s, 1), "register_ms": {"p50": pct(st.lat.get("register", []), 50), "p95": pct(st.lat.get("register", []), 95)}},
        "run_wall_seconds": round(wall, 1),
        "requests": {k: {"count": len(v), "errors": st.err.get(k, 0), "p50_ms": pct(v, 50), "p95_ms": pct(v, 95), "p99_ms": pct(v, 99), "max_ms": pct(v, 100)}
                     for k, v in sorted(st.lat.items()) if k != "register"},
        "errors_by_name": st.err, "errors_by_status": {str(k): v for k, v in st.codes.items()},
        "messages": {"sent_ok": total_sent, "delivered_to_receiver": len(delivered), "lost": total_sent - len(delivered), "duplicates_seen": len(dups),
                     "send_throughput_per_s": round(total_sent / wall, 1)},
        "delivery_latency_ms": {"p50": pct(delivered, 50), "p95": pct(delivered, 95), "p99": pct(delivered, 99), "mean": round(statistics.mean(delivered) * 1000, 1) if delivered else None},
    }
    print(json.dumps(report, indent=2))
    return 0 if report["messages"]["lost"] == 0 and not dups else 1


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base", default="http://127.0.0.1:8000")
    p.add_argument("--pairs", type=int, default=20)
    p.add_argument("--duration", type=int, default=30)
    p.add_argument("--rate", type=float, default=1.0)
    p.add_argument("--setup-concurrency", type=int, default=8)
    sys.exit(asyncio.run(main_async(p.parse_args())))


if __name__ == "__main__":
    main()
