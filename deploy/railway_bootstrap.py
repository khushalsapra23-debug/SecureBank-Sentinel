"""Railway pre-deploy step: schema, restricted runtime role, grants and an access credential.

Safe to run on every deploy. Needs SENTINEL_OWNER_DATABASE_URL (the database's own URL),
GLOBAL_DATABASE_URL (the sentinel_runtime login) and GLOBAL_REDIS_URL.
"""
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import insert, select, text, update
from sqlalchemy.engine import make_url
from global_sentinel import create_app, digest, banks, credentials, incidents, SCOPED

BANK = "demo-bank-a"
LIFETIME = 30 * 86400


def seed(app, engine):
    """Give a demo bank with no open incident a synthetic one, through the signed telemetry route.

    `app` serves requests as the runtime role; `engine` is the owner, which manages credentials.
    """
    with engine.connect() as conn:  # the owner is a superuser, so row security does not hide rows
        if conn.execute(select(incidents.c.id).where(incidents.c.bank == BANK,
                                                     incidents.c.status == "open").limit(1)).first():
            return
    token = secrets.token_urlsafe(32)
    with engine.begin() as conn:
        conn.execute(insert(credentials).values(digest=digest(token), bank=BANK, subject="demo-sensor",
                                                role="sensor", active=True, expires=time.time() + 300))
    samples = [(a, "demo-payment-api", "API", sig) for a in ("demo-acct-1", "demo-acct-2", "demo-acct-3")
               for sig in ("service_error", "traffic_spike")]
    samples += [("demo-acct-1", "demo-upi", "UPI", sig) for sig in ("payment_velocity", "new_beneficiary")]
    client = app.test_client()
    try:
        for account, service, channel, signal in samples:
            body = json.dumps({"account": account, "service": service, "channel": channel,
                               "signal": signal, "indicator": "demo-cluster"}).encode()
            stamp, nonce = str(int(time.time())), secrets.token_urlsafe(24)
            signature = hmac.new(token.encode(), f"{stamp}.{nonce}.{hashlib.sha256(body).hexdigest()}".encode(),
                                 hashlib.sha256).hexdigest()
            response = client.post("/api/telemetry", base_url="https://localhost", data=body,
                                   content_type="application/json", headers={
                "Authorization": "Bearer " + token, "X-Sentinel-Timestamp": stamp,
                "Idempotency-Key": nonce, "X-Sentinel-Signature": signature})
            if response.status_code != 201:
                raise SystemExit(f"Synthetic seeding failed with HTTP {response.status_code}")
    finally:
        with engine.begin() as conn:
            conn.execute(update(credentials).where(credentials.c.digest == digest(token)).values(active=False))


def provision(engine, token, role, variable):
    """Issue or renew the demo bank credential for one role. The subject is the role name."""
    if not 32 <= len(token) <= 128:
        raise SystemExit(variable + " must be 32 to 128 characters.")
    expires = time.time() + LIFETIME
    with engine.begin() as conn:
        if not conn.execute(select(banks.c.id).where(banks.c.id == BANK)).first():
            conn.execute(insert(banks).values(id=BANK))
        found = conn.execute(select(credentials).where(credentials.c.digest == digest(token))).first()
        if found:  # a revoked credential stays revoked
            conn.execute(update(credentials).where(credentials.c.digest == digest(token)).values(expires=expires))
        else:
            conn.execute(insert(credentials).values(digest=digest(token), bank=BANK, subject=role,
                                                    role=role, active=True, expires=expires))
        if role != "analyst":  # changing the variable revokes that role's previous token
            conn.execute(update(credentials).where(credentials.c.bank == BANK, credentials.c.subject == role,
                         credentials.c.role == role, credentials.c.digest != digest(token)).values(active=False))


def main():
    owner = make_url(os.environ["SENTINEL_OWNER_DATABASE_URL"]).set(drivername="postgresql+psycopg")
    runtime = make_url(os.environ["GLOBAL_DATABASE_URL"])
    role, password = runtime.username, runtime.password
    if role != "sentinel_runtime" or not password:
        raise SystemExit("GLOBAL_DATABASE_URL must log in as sentinel_runtime with a password.")
    app = create_app({"DATABASE_URL": owner.render_as_string(hide_password=False)})
    engine = app.extensions["global_engine"]
    result = app.test_cli_runner().invoke(args=["init-db"])
    if result.exit_code:
        raise SystemExit(f"Schema initialization failed: {type(result.exception).__name__}")
    tables = ", ".join("public." + t.name for t in SCOPED)
    with engine.begin() as conn:
        if not conn.execute(text("SELECT 1 FROM pg_roles WHERE rolname=:r"), {"r": role}).first():
            conn.exec_driver_sql(f"CREATE ROLE {role} LOGIN")
        # ALTER ROLE takes no bind parameters, so let the server quote the password.
        conn.exec_driver_sql(conn.execute(
            text("SELECT format('ALTER ROLE sentinel_runtime PASSWORD %L', CAST(:p AS text))"),
            {"p": password}).scalar_one().replace("%", "%%"))
        conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {role}")
        conn.exec_driver_sql(f"GRANT SELECT ON public.gb_schema_version, public.gb_credentials, {tables} TO {role}")
        conn.exec_driver_sql(f"GRANT INSERT ON {tables} TO {role}")
        conn.exec_driver_sql(f"GRANT UPDATE ON public.gb_incidents, public.gb_proposals, "
                             f"public.gb_recovery, public.gb_intelligence, public.gb_notifications TO {role}")

    token = os.environ.get("SENTINEL_ACCESS_TOKEN", "")
    if token:
        provision(engine, token, "analyst", "SENTINEL_ACCESS_TOKEN")
        seed(create_app(), engine)  # create_app() uses the restricted runtime login
    approver = os.environ.get("SENTINEL_APPROVER_TOKEN", "")
    if approver:
        if approver == token:
            raise SystemExit("SENTINEL_APPROVER_TOKEN must differ from SENTINEL_ACCESS_TOKEN.")
        provision(engine, approver, "approver", "SENTINEL_APPROVER_TOKEN")
    responder = os.environ.get("SENTINEL_RESPONDER_TOKEN", "")
    if responder:
        if responder in (token, approver):
            raise SystemExit("SENTINEL_RESPONDER_TOKEN must differ from the other role tokens.")
        provision(engine, responder, "responder", "SENTINEL_RESPONDER_TOKEN")
    print("Database ready.")


if __name__ == "__main__":
    main()
