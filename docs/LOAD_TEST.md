# Load test results

Tool: `python -m scripts.loadtest` (in this repo). Raw output of each run: `docs/load-results/*.json`.

## Conditions (read these before quoting any number)

- One small sandbox VM: **2 vCPU, 8 GB RAM**. The load generator, the app (one Uvicorn process), and PostgreSQL 16 all ran on the **same two cores**, so the numbers are a floor, not what a dedicated server would do.
- Direct HTTP to Uvicorn on localhost. **No Tor in the path.** Over a real onion service every request adds Tor circuit latency (typically hundreds of ms to seconds), which this test does not measure.
- Rate limits were raised for the run (otherwise they, not the server, are what you measure). Registration used the server's real Argon2 settings.
- "Pair" = two accounts in a direct chat. The sender posts 2 messages/s, the receiver long-polls like the web client and fetches new messages; the receiver also lists chats and the inbox every 2 s. Messages are ciphertext-shaped placeholders; browser-side OpenPGP cost is not included.
- Duration 20–30 s per run. These are short runs, not soak tests.

## Results (measured)

| Run | Accounts | Messages sent | Send throughput | Send p50 / p95 / p99 | End-to-end delivery p50 / p95 | Lost | Duplicates | HTTP errors |
|---|---|---|---|---|---|---|---|---|
| 2 pairs | 4 | 80 | 3.2 msg/s | 27 / 60 / 77 ms | 53 / 90 ms | 0 | 0 | 0 |
| 10 pairs | 20 | 400 | 16.0 msg/s | 117 / 184 / 225 ms | 220 / 339 ms | 0 | 0 | 0 |
| 25 pairs | 50 | 444 | 12.3 msg/s | 564 / 1195 / 19880 ms | 1030 / 20630 ms | 6 not seen by receiver | 0 | 40 × HTTP 503 |

## What this says

- Up to about **20 concurrently active accounts / ~16 messages per second** on this box, everything was delivered once, in order of arrival, with sub-second latency.
- At **50 active accounts (about 100 requests/s including polling)** the box was saturated: requests queued for a database connection, waited the 10 s pool timeout, and were answered with **503** (by design: the server sheds load instead of hanging). Delivery latency collapsed. The 6 "lost" messages were accepted by the server but the receiver's fetch had been answered 503 near the end of the window and the receiver then stopped; I did not verify on the server side that they were stored, so treat that as "not confirmed delivered", not as proof of loss.
- Throughput per core is therefore modest. **This test does not support a claim of thousands of users.** To know your own ceiling, run the tool against your real deployment; a dedicated 4+ vCPU host with PostgreSQL on separate resources will do better, but I have not measured it.
- Not tested: more than one app instance (long-poll wake-ups are in-process, so run a single instance), sustained hours-long load, large attachments under load, a real onion service.

## Bug found by this test

Two requests creating the same new rate-limit counter at the same moment raised an unhandled `IntegrityError` (HTTP 503) during concurrent registration. Fixed in `app/security/ratelimit.py`; regression test `tests/test_reliability.py::test_concurrent_first_hits_on_a_new_counter_do_not_fail` (PostgreSQL) fails without the fix and passes with it.

## Database outage drill (real PostgreSQL 16, running app)

`python -m scripts.outage_drill` stops the database, probes, starts it again. Result of the run: liveness stayed 200; readiness turned 503; API calls answered 503 in about 10 ms; after the database came back, requests succeeded **without restarting the app** (login with a wrong password returned the normal 401). Outage was about 1.3 s (a local `pg_ctl` restart), so this shows recovery works, not how the app behaves in a long outage.
