"""Database-outage drill against a RUNNING server. You stop and start the database yourself (or pass --stop-cmd/--start-cmd).

    python -m scripts.outage_drill --base http://127.0.0.1:8123 --stop-cmd "pg_ctl -D DIR stop -m fast" --start-cmd "pg_ctl -D DIR start"   (run as a user that may do so; commands are not run through a shell)

Checks, with real requests: liveness stays 200 while the database is down; readiness turns 503; API calls answer 503 (not a
crash or a hang); and after the database returns, requests succeed again WITHOUT restarting the app. Prints timings."""
import argparse
import shlex
import subprocess
import sys
import time

import httpx


def code(c, path):
    try:
        return c.get(path, timeout=15).status_code
    except httpx.HTTPError as e:
        return type(e).__name__


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base", required=True)
    p.add_argument("--stop-cmd", required=True)
    p.add_argument("--start-cmd", required=True)
    a = p.parse_args()
    c = httpx.Client(base_url=a.base)
    results = {"before": {"readyz": code(c, "/readyz")}}
    subprocess.run(shlex.split(a.stop_cmd), check=True, capture_output=True)  # noqa: S603 - the operator supplies these commands on purpose
    t0 = time.perf_counter()
    time.sleep(1)
    t1 = time.perf_counter()
    results["down"] = {"livez": code(c, "/livez"), "readyz": code(c, "/readyz"), "api_pow_challenge": code(c, "/api/auth/pow-challenge"),
                       "api_login_503_time_s": None}
    r = c.post("/api/auth/login", json={"username": "x", "password": "y" * 12}, timeout=30)
    results["down"]["api_login"] = r.status_code
    results["down"]["api_login_503_time_s"] = round(time.perf_counter() - t1, 2)
    subprocess.run(shlex.split(a.start_cmd), check=True, capture_output=True)  # noqa: S603 - the operator supplies these commands on purpose
    t2 = time.perf_counter()
    while time.perf_counter() - t2 < 60:
        if code(c, "/readyz") == 200:
            break
        time.sleep(0.25)
    results["recovered_after_start_s"] = round(time.perf_counter() - t2, 2)
    results["after"] = {"readyz": code(c, "/readyz"), "login_wrong_password": c.post("/api/auth/login", json={"username": "x", "password": "y" * 12}).status_code}
    results["total_outage_s"] = round(time.perf_counter() - t0, 1)
    print(results)
    ok = (results["down"]["livez"] == 200 and results["down"]["readyz"] == 503 and results["down"]["api_login"] == 503
          and results["after"]["readyz"] == 200 and results["after"]["login_wrong_password"] == 401)
    print("OUTAGE DRILL:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
