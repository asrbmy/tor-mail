-- Reproducible query-plan check for the hot read paths. Run against a SCRATCH PostgreSQL database that has been migrated
-- (alembic upgrade head) and seeded; never against production data. See docs/SCALING.md section 2a for the seeding used.
-- usage: psql -d scratch -v uid="'<user uuid>'" -f scripts/query_plans.sql
\echo session lookup
explain analyze select * from sessions where token_hash = (select token_hash from sessions limit 1 offset 777);
\echo my chats
explain analyze select c.*, m.* from chats c join chat_members m on m.chat_id = c.id where m.user_id = :uid::uuid and m.hidden is false order by c.updated_at desc limit 300;
\echo expiry purge
explain analyze select count(*) from chat_messages where expires_at < now();
