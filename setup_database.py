"""Initialize a dedicated database and grant a pre-created restricted runtime role."""
import argparse
import getpass
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["SENTINEL_GLOBAL_DEV"] = "0"

from sqlalchemy import text
from global_sentinel import create_app, SCOPED


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--issue-demo-tokens", action="store_true",
                        help="Issue synthetic-bank analyst and sensor credentials")
    args = parser.parse_args()
    owner = getpass.getpass("Schema-owner SQLAlchemy URL (TLS verify-full): ").strip()
    redis = getpass.getpass("Redis TLS URL (rediss://): ").strip()
    role = input("Existing restricted PostgreSQL runtime role: ").strip()
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", role):
        raise SystemExit("Use a lowercase PostgreSQL role name.")
    app = create_app({"DATABASE_URL": owner, "REDIS_URL": redis, "DEV": False})
    engine = app.extensions["global_engine"]
    with engine.connect() as conn:
        row = conn.execute(text("""SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb,
            pg_has_role(CAST(:role AS name), current_user, 'MEMBER')
            FROM pg_roles WHERE rolname=:role"""), {"role": role}).first()
        if row is None or any(row):
            raise SystemExit("Runtime role must exist and have no elevated privileges or owner membership.")
    result = app.test_cli_runner().invoke(args=["init-db"])
    if result.exit_code:
        raise SystemExit("Schema initialization failed. Review the database configuration securely.")
    quoted = engine.dialect.identifier_preparer.quote_identifier(role)
    tables = ", ".join("public." + t.name for t in SCOPED)
    with engine.begin() as conn:
        conn.exec_driver_sql(f"GRANT USAGE ON SCHEMA public TO {quoted}")
        conn.exec_driver_sql(f"GRANT SELECT ON public.gb_schema_version, public.gb_credentials, {tables} TO {quoted}")
        conn.exec_driver_sql(f"GRANT INSERT ON {tables} TO {quoted}")
        conn.exec_driver_sql(f"GRANT UPDATE ON public.gb_incidents, public.gb_proposals, "
                             f"public.gb_recovery, public.gb_intelligence, public.gb_notifications TO {quoted}")
    print("Schema initialized and runtime grants applied. Check readiness after deployment.")
    if args.issue_demo_tokens:
        for role_name in ("analyst", "sensor"):
            result = app.test_cli_runner().invoke(args=["issue-token"],
                                                  input=f"demo-bank-a\n{role_name}\n{role_name}\n")
            match = re.search(r"Token shown once: ([A-Za-z0-9_-]+)", result.output)
            if result.exit_code or not match:
                raise SystemExit("Token issuance failed.")
            print(f"demo-bank-a {role_name} token: {match.group(1)}")
        print("Keep tokens private. They expire after 24 hours.")


if __name__ == "__main__":
    main()
