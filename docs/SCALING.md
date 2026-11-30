# Scaling: what is measured, what is estimated, what is not done

Tor-Mail is **not** proven to support a million users, and this document does not claim it. It separates three things:
**measured** (a run happened and the output is in `docs/load-results/`), **derived** (arithmetic from measured numbers and code, shown so you can check it), and
**not done**. Nothing here is a benchmark of a larger deployment.

## 1. Measured today (see `docs/LOAD_TEST.md` for conditions)
One 2 vCPU / 8 GB VM running the load generator, one Uvicorn process and PostgreSQL 16 together, no Tor in the path:
about 16 messages/s with 20 active accounts (send p95 184 ms, nothing lost or duplicated); at 50 active accounts (~100 requests/s) the database pool saturated, the server
shed load with 503, and delivery latency collapsed. That is the only measured ceiling. Everything below the next heading is reasoning, not measurement.

## 2. Bottlenecks found by reading the code (not profiled, ranked by expected impact)
1. **Idle long polls cost database queries.** A waiting chat client re-checks the database every 5 s (`POLL_RECHECK_SECONDS` in `app/routes/chats.py`) so that it also works across several
   processes. Derived: *N* connected clients cause about *N* / 5 queries/s while nothing is happening (10,000 clients: ~2,000 queries/s of pure waiting). This, not message sending, is likely the first wall.
   The fix is a cross-process wake-up (PostgreSQL `LISTEN/NOTIFY`, no new service) so idle clients cost nothing. Not implemented.
2. **Single instance only.** Wake-ups are in-process (`app.state.chat_waiters`). A second instance works but clients on it only see new messages at the 5 s recheck. Supported, slower; the item above removes the gap.
3. **Argon2id is the most expensive request** (default 64 MiB and 3 passes per hash). Before this round nothing capped how many ran at once, so a login/registration burst could use `threads x 64 MiB`.
   **Changed:** `PasswordService` now allows at most `TORMAIL_AUTH_MAX_CONCURRENT` (default 4) hashes at a time; a request that cannot get a slot within `TORMAIL_AUTH_QUEUE_TIMEOUT_SECONDS` (5 s) gets
   `503` with `Retry-After`. Cost parameters were not lowered. Tested in `tests/test_auth_concurrency.py` (peak concurrency equals the cap; overload returns 503; recovery works). Not measured under load: the right cap depends on your cores and RAM.
4. **Attachments are stored in PostgreSQL** (`chat_blobs.data`). That inflates the database, backups and replication and makes downloads compete with queries. Move to object storage behind a storage interface; the encryption
   protocol does not change because the data is already ciphertext. Not implemented.
5. **Database pool is small by default** (10 + 10 overflow, 10 s timeout, which is what produced the 503s above). More app processes need a pooler (PgBouncer in transaction mode) rather than a bigger pool per process. Not implemented or tested.
6. **Sessions and rate limits live in the database.** Correct and consistent across instances (good for a stateless app), but every request does a session lookup. A cache would help only after measurement shows it matters, and it must fail closed.
7. **Tables that grow without bound:** `chat_messages`, `message_recipients`, `security_events`, `audit_log`. Cursor pagination is already used for chat history. Partitioning is not justified by any measurement yet.

## 3. Capacity arithmetic (derived, assumptions stated, not guaranteed)
Assumptions: a connected client holds one long poll that renews every ~25 s and generates ~0.05 other requests/s; 5 % of concurrent users send a message each minute; Tor adds latency but not server load.

| Scenario | Idle-poll DB queries/s (N / 5) | Other requests/s (N x 0.05) | Messages/s (N x 5 % / 60) |
|---|---|---|---|
| 10,000 concurrent | 2,000 | 500 | ~8 |
| 50,000 concurrent | 10,000 | 2,500 | ~42 |
| 100,000 concurrent | 20,000 | 5,000 | ~83 |

Reading it: message rates are small; the idle-poll column is what overwhelms a database. The measured box saturated near 100 requests/s total, so the 10,000-user row is roughly **20-fold above what has been
shown to work**, and linear scaling with more hardware is a hypothesis to be tested, not a fact. 1 million *registered* accounts with ~100,000 daily users is a database-size question (accounts and keys are small) that is far
easier than the concurrency question. No CPU/RAM/bandwidth sizing is given because no measurement supports a number.

## 4. Recommended path (in order, each step measured before the next)
1. Replace the 5 s recheck with `LISTEN/NOTIFY` wake-ups; re-run `scripts/loadtest.py` with more pairs and record the new ceiling.
2. Run the app with several processes on a host with PostgreSQL on separate resources; add PgBouncer; record results.
3. Move attachments to S3-compatible storage; keep authorization in the app (no public URLs).
4. Only if measurements demand it: read replicas for history queries, partitioning of `chat_messages` by time.
5. Tor: one onion service has its own limits, which I have not measured. Scaling it means several onion-service instances for the same address (Tor's OnionBalance) with backends that share the database. That design is not built or tested here.
Redis or a message queue are **not** recommended yet: PostgreSQL can carry the wake-ups, and a second stateful service adds failure modes.

## 5. Not done in this round (be explicit)
No baseline-versus-after comparison beyond item 3's unit tests, no multi-instance test, no Tor throughput test, no object storage, no PgBouncer, no `LISTEN/NOTIFY`, no Locust/k6 suite (the in-repo `scripts/loadtest.py` is the only tool),
no read replicas or partitioning, no capacity numbers beyond the table above.
