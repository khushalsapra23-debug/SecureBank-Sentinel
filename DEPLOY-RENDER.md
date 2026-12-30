# Online deployment on Render

This is a synthetic evaluation deployment. It is not a live bank security service.
The web service is public; incident APIs require bank-scoped credentials. Do not
upload real banking data, publish tokens, or enable development mode online.

## Before deploying

1. Upload the files in the deployment setup ZIP to the repository root, preserving
   the deploy/ folder. Commit them. Never commit passwords or connection URLs.
2. Create a Render account and review its pricing. The Blueprint requests a paid
   starter web service. PostgreSQL and a TLS-enabled Redis-compatible service are
   separate and may cost extra. Free services have availability and retention limits.
3. Provision a dedicated PostgreSQL database with TLS certificate verification.
   Use a schema-owner identity and a separate restricted runtime login. The runtime
   login must not own the database/tables, inherit the owner, or have superuser,
   CREATEROLE, CREATEDB or BYPASSRLS privileges. Ask your database administrator to
   create these identities if your provider does not expose role management.
4. Provision a Redis-compatible endpoint that supports authenticated TLS (rediss).
   Render's internal Redis URL is normally redis:// and does not satisfy this
   application's TLS requirement. Use a verified TLS endpoint and restrict access
   to authorised network sources. Check provider certificate trust and connectivity.

## Initialize the database

From a trusted operator computer, install Python 3.12 and run from the repository root.
Use a private terminal. The setup script prompts for secrets without echoing them.
The schema-owner SQLAlchemy URL must use postgresql+psycopg:// and
sslmode=verify-full. Configure the trusted CA for libpq, for example with
sslrootcert=system on supported libpq versions. Do not paste URLs into chat.

    python -m pip install -r requirements-deploy.txt
    python deploy/setup_database.py --issue-demo-tokens

Enter the owner URL, Redis rediss URL and existing restricted role name when asked.
The script initializes schema v2, grants runtime permissions and prints short-lived
synthetic analyst and sensor tokens. Store them securely. Run without
--issue-demo-tokens for schema setup only. Repeating the flag issues additional
credentials. Tokens expire after 24 hours. Revoke them with the operator CLI when
no longer needed. See GLOBAL-PLATFORM.md for identity provisioning details.

## Deploy

1. Open https://dashboard.render.com and choose New > Blueprint.
2. Connect the GitHub repository and select the branch containing render.yaml.
3. Review the paid service plan and provide GLOBAL_DATABASE_URL using the
   restricted runtime login, not the schema owner. Use
   postgresql+psycopg://... with sslmode=verify-full and trusted CA configuration.
4. Provide GLOBAL_REDIS_URL using the authenticated rediss:// endpoint.
5. Deploy the Blueprint. Render assigns an HTTPS onrender.com address. The
   /health/ready check verifies database schema, runtime security checks and Redis.
   A failed check means the configuration needs correction; inspect private logs.
6. Open the HTTPS address and paste the analyst token. For synthetic incidents,
   run python deploy/seed_synthetic.py locally and enter the HTTPS origin and sensor
   token at the prompts. Refresh the dashboard.

The Blueprint creates only the web service. It deliberately does not create or
publish credentials, databases or Redis instances. Do not set SENTINEL_GLOBAL_DEV=1
in the hosted service. GLOBAL_TRUST_PROXY=1 assumes Render's trusted ingress and
no direct untrusted access to the application server.

## Boundaries

This configuration is unverified against a live Render account and PostgreSQL
instance in this environment. Use the PostgreSQL integration tests and a security
review before exposing an environment to users. Real bank deployment requires
authorised integrations, managed identity and MFA, independent audit protection,
monitoring, backups, recovery drills and approved live response controls.

Render references
- https://render.com/docs/deploy-flask
- https://render.com/docs/blueprint-spec
- https://render.com/docs/key-value
- https://render.com/docs/postgresql-creating-connecting
- https://render.com/docs/free

## Deploy on Railway

Add Postgres and Redis from Railway's templates, then set on the web service:

- `SENTINEL_RUNTIME_PASSWORD`: a long random value, letters and digits only
- `SENTINEL_OWNER_DATABASE_URL=${{Postgres.DATABASE_URL}}`
- `GLOBAL_DATABASE_URL=postgresql+psycopg://sentinel_runtime:${{SENTINEL_RUNTIME_PASSWORD}}@${{Postgres.RAILWAY_PRIVATE_DOMAIN}}:5432/${{Postgres.PGDATABASE}}`
- `GLOBAL_REDIS_URL=${{Redis.REDIS_URL}}`
- `GLOBAL_TRUST_PROXY=1`
- `SENTINEL_ACCESS_TOKEN`: 32 to 128 random characters. This is what you paste into the site.
  It signs in as an analyst on a synthetic bank and lasts 30 days from the latest deploy.

- `SENTINEL_APPROVER_TOKEN` (optional): another 32 to 128 random characters, different from the
  analyst token. It signs in as an approver on the same synthetic bank, to approve or reject
  the analyst's proposals. It also lasts 30 days from the latest deploy.
- `SENTINEL_RESPONDER_TOKEN` (optional): a third distinct random value. It signs in as a responder,
  who simulates approved actions, rolls them back and acknowledges escalations. Same 30 days.
  Changing the approver or responder value and redeploying revokes that role's previous token.
  A deploy also adds a new synthetic incident when the demo bank has no open one.

Demo order: analyst proposes; approver approves or rejects; responder simulates and then rolls back;
analyst records the three recovery checks; approver verifies recovery and closes the incident.

Pre-deploy command: `python deploy/railway_bootstrap.py`. Health check path: `/health/ready`.

Connections to `*.railway.internal` hosts are accepted without TLS, because Railway's private
network is already encrypted. All other hosts still require verified TLS. The owner URL is
also visible to the web process on this setup, so use it for synthetic data only.
