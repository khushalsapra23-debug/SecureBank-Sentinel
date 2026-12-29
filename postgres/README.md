# PostgreSQL migration and tenant isolation (design; the app still uses SQLite)
1. Introduce Alembic and a data-access layer; keep SQLite behaviour under test.
2. Add `tenant_id` to every table, key and foreign key. Derive it from the authenticated account, never from request input.
3. Per transaction: `SELECT set_config('app.tenant_id', %s, true)`, so pooled connections cannot leak it.
4. Migrate: copy into a staging database as the first tenant, compare row counts, freeze writes, copy, verify, switch.
   Old audit entries keep their original chain: verify and anchor it before moving.
5. Roll back to the untouched SQLite file if checks fail before writes resume.

RLS does not protect against a superuser, the schema owner, or injected SQL that changes `app.tenant_id`.
Banks needing stronger separation should get a database each.

Test: `psql -d empty_db -f 001_tenant.sql -f test_isolation.sql`

