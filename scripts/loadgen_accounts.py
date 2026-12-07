"""Creates test accounts and direct chats for the Locust and k6 scripts in loadtest/ (they cannot solve the proof-of-work themselves).

    python -m scripts.loadgen_accounts --base http://127.0.0.1:8000 --pairs 50 --out loadtest/accounts.json

Run against a TEST server started with raised rate limits (see scripts/loadtest.py). The file holds throw-away passwords for test accounts
only; do not point this at a real server and do not commit the output."""
import argparse
import asyncio
import json
import uuid

import httpx

from scripts.loadtest import PW, Stats, make_user


async def main_async(a) -> None:
    st, run_id = Stats(), uuid.uuid4().hex[:6]
    sem = asyncio.Semaphore(a.setup_concurrency)
    users = await asyncio.gather(*[make_user(a.base, st, f"lg{run_id}{i:04d}", sem) for i in range(a.pairs * 2)])
    out = []
    for i in range(a.pairs):
        (c, h), (_, _) = users[2 * i], users[2 * i + 1]
        r = await c.post("/api/chats", headers=h, json={"kind": "direct", "username": f"lg{run_id}{2 * i + 1:04d}"})
        if r.status_code != 201:
            raise SystemExit(f"create chat failed: {r.status_code}")
        out.append({"username": f"lg{run_id}{2 * i:04d}", "password": PW, "peer": f"lg{run_id}{2 * i + 1:04d}"})
        out.append({"username": f"lg{run_id}{2 * i + 1:04d}", "password": PW, "peer": f"lg{run_id}{2 * i:04d}"})
    for c, _ in users:
        await c.aclose()
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(out, f)
    print(f"wrote {len(out)} accounts ({a.pairs} chats) to {a.out}")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--base", default="http://127.0.0.1:8000")
    p.add_argument("--pairs", type=int, default=20)
    p.add_argument("--out", default="loadtest/accounts.json")
    p.add_argument("--setup-concurrency", type=int, default=8)
    asyncio.run(main_async(p.parse_args()))


if __name__ == "__main__":
    main()
