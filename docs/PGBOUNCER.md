# PgBouncer (optional) and load-test scripts

**Status: written, not run.** Nothing here has been started with real containers, and no load figure in this repository comes from these files.
The only measured numbers are in `docs/LOAD_TEST.md` (one small VM, no PgBouncer).

## Why you might want it
Each app process keeps its own pool (`TORMAIL_DB_POOL_SIZE` + `TORMAIL_DB_MAX_OVERFLOW`). With several processes or instances, or many long polls
waiting on the pool, PostgreSQL's connection limit is the first wall. PgBouncer in *transaction* mode lets many client connections share few server
connections. One instance on a small server usually does not need it.

## What the app does differently with `TORMAIL_DB_PGBOUNCER=true`
- psycopg server-side prepared statements are switched off (`prepare_threshold=None`); they do not survive transaction pooling.
- The `statement_timeout` startup option is not sent (PgBouncer refuses unknown startup parameters). **You must set it on the role instead**:
  `ALTER ROLE tormail SET statement_timeout = '15s';` (the default the app uses without PgBouncer is `TORMAIL_DB_STATEMENT_TIMEOUT_MS`, 15000).
- `TORMAIL_DATABASE_DIRECT_URL` is required (the app refuses to start without it). It must point at PostgreSQL itself, not PgBouncer. It is used for
  the chat wake-up listener (`LISTEN/NOTIFY` needs one long-lived session, which a transaction pooler cannot give) and for Alembic migrations.
  Run migrations with that URL: `docker compose run --rm app alembic upgrade head` uses it automatically when set.
- Everything else (row locks with `FOR UPDATE`, ordinary transactions, `pg_notify` inside a transaction) works through transaction pooling. Session
  features (`SET`, advisory locks, `LISTEN`) are not used by the app except the listener above.

## Setup with the compose overlay
1. Choose and verify a PgBouncer image; set `PGBOUNCER_IMAGE` (pin the digest). I did not pick one for you.
2. Create `userlist.txt` containing the SCRAM verifier of the `tormail` role (`select rolname, rolpassword from pg_authid where rolname='tormail'`), format `"tormail" "SCRAM-SHA-256$..."`.
   Keep it out of git and `chmod 600`. Set `PGBOUNCER_USERLIST` to its path.
3. `ALTER ROLE tormail SET statement_timeout = '15s';`
4. `docker compose -f docker-compose.yml -f docker-compose.pgbouncer.yml up -d --build`
5. Watch for errors, then check `SHOW POOLS;` and `SHOW STATS;` on PgBouncer's admin console, and that chats still wake instantly (the direct listener).

Sizing: `default_pool_size` x number of databases/users must stay below PostgreSQL `max_connections`. Whether 20 is right for you is something to measure.
PgBouncer sits on the internal `backend` network only; it publishes no port.

## Making `list_chats` cheaper (done and tested)
The chat list used to run one extra query per chat for its latest message (up to 300). It now runs a fixed number of queries
(`tests/test_chat_list_queries.py` checks that 13 chats cost the same number of queries as 1). This is a query-count test, not a speed measurement.

## Load-test scripts (`loadtest/`)
- Accounts need proof-of-work, which k6 cannot do, so create test accounts first: `python -m scripts.loadgen_accounts --pairs 50 --out loadtest/accounts.json`
  (against a TEST server with raised limits; the file holds throw-away test passwords and must not be committed).
- Locust: `locust -f loadtest/locustfile.py --host http://127.0.0.1:8000 --users 100 --spawn-rate 5`
- k6: `k6 run -e BASE=http://127.0.0.1:8000 -e VUS=50 loadtest/k6.js`
- They send fake ciphertext-shaped text over the API. They do not include browser OpenPGP work, Tor latency, attachments, or federation, so results are
  an upper bound for API capacity, not what users will feel on an onion service. Neither script has been executed (neither Locust nor k6 is installed here).
