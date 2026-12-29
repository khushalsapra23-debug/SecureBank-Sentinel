"""Optional PostgreSQL RLS integration test against a disposable global_test database."""
import os
import secrets
import uuid

import pytest
from sqlalchemy import create_engine, text, select
from sqlalchemy.engine import make_url

import global_sentinel as s


@pytest.mark.skipif(not os.getenv("GLOBAL_TEST_POSTGRES_URL"), reason="Disposable PostgreSQL not configured")
def test_postgres_forced_rls(monkeypatch):
    url = make_url(os.environ["GLOBAL_TEST_POSTGRES_URL"])
    if url.drivername != "postgresql+psycopg" or url.database != "global_test":
        pytest.fail("Use only the disposable global_test database")
    monkeypatch.setenv("SENTINEL_GLOBAL_DEV", "1")
    schema, role, password = "test_" + uuid.uuid4().hex, "test_" + uuid.uuid4().hex, secrets.token_hex(24)
    admin = create_engine(url, hide_parameters=True)
    with admin.begin() as c:
        c.exec_driver_sql("CREATE SCHEMA " + schema)
        c.exec_driver_sql(f"CREATE ROLE {role} LOGIN PASSWORD '{password}' NOSUPERUSER NOBYPASSRLS")
    owner_url = url.update_query_dict({"options":"-csearch_path=" + schema})
    owner = runtime = None
    try:
        owner = s.create_app({"TESTING":True, "DATABASE_URL":owner_url.render_as_string(hide_password=False),
                              "REDIS_URL":"memory://", "DEV":True})
        runner = owner.test_cli_runner()
        assert runner.invoke(args=["init-db"]).exit_code == 0
        seed = runner.invoke(args=["seed-demo"])
        assert seed.exit_code == 0, seed.output
        import re
        tokens = dict(re.findall(r"(demo-bank-[ab] \w+) token: ([A-Za-z0-9_-]+)", seed.output))
        with admin.begin() as c:
            c.exec_driver_sql(f"GRANT USAGE ON SCHEMA {schema} TO {role}")
            c.exec_driver_sql(f"GRANT SELECT ON ALL TABLES IN SCHEMA {schema} TO {role}")
            c.exec_driver_sql(f"GRANT INSERT ON {schema}.gb_events, {schema}.gb_incidents, {schema}.gb_proposals, {schema}.gb_audit, {schema}.gb_receipts, {schema}.gb_recovery, {schema}.gb_intelligence, {schema}.gb_notifications TO {role}")
            c.exec_driver_sql(f"GRANT UPDATE ON {schema}.gb_incidents, {schema}.gb_proposals, {schema}.gb_recovery, {schema}.gb_intelligence, {schema}.gb_notifications TO {role}")
        runtime_url = owner_url.set(username=role,password=password)
        runtime = s.create_app({"TESTING":True, "DATABASE_URL":runtime_url.render_as_string(hide_password=False),
                                "REDIS_URL":"memory://", "DEV":False})
        client = runtime.test_client()
        for bank in ("a","b"):
            response = client.get("/api/incidents", headers={"Authorization":"Bearer "+tokens["demo-bank-"+bank+" analyst"]})
            assert response.status_code == 200
            assert {i["bank"] for i in response.json["incidents"]} == {"demo-bank-"+bank}
        with runtime.extensions["global_engine"].begin() as c:
            assert c.execute(select(s.events)).all() == []
            c.execute(text("SELECT set_config('app.tenant_id', 'demo-bank-a', true)"))
            assert {r.bank for r in c.execute(select(s.events))} == {"demo-bank-a"}
    finally:
        if runtime:
            runtime.extensions["global_engine"].dispose()
        if owner:
            owner.extensions["global_engine"].dispose()
        with admin.begin() as c:
            c.exec_driver_sql("DROP SCHEMA " + schema + " CASCADE")
            c.exec_driver_sql("DROP ROLE " + role)
        admin.dispose()

