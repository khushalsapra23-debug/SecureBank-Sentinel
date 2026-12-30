import re
import time
import hashlib
import hmac
import json

import pytest
from sqlalchemy import insert, select, update

import global_sentinel as s


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_GLOBAL_DEV", "1")
    app = s.create_app({"TESTING": True, "DATABASE_URL": "sqlite:///" + str(tmp_path / "test.db"),
                        "REDIS_URL": "memory://", "DEV": True})
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    result = runner.invoke(args=["seed-demo"])
    assert result.exit_code == 0, result.output
    tokens = dict(re.findall(r"(demo-bank-[ab] \w+) token: ([A-Za-z0-9_-]+)", result.output))
    assert len(tokens) == 10
    return app, app.test_client(), tokens


def call(client, token, path, body=None):
    headers = {"Authorization": "Bearer " + token}
    return client.get(path, headers=headers) if body is None else client.post(path, headers=headers, json=body)


def test_readiness_requires_initialized_schema(env):
    app, client, _ = env
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").status_code == 200
    with app.extensions["global_engine"].begin() as conn:
        conn.execute(update(s.versions).values(version=999))
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json == {"status": "unavailable"}


def test_overview_scoped_and_upi(env):
    _, client, tokens = env
    sensor = tokens["demo-bank-a sensor"]
    a, b = tokens["demo-bank-a analyst"], tokens["demo-bank-b analyst"]
    before = call(client, a, "/api/overview").json
    other = call(client, b, "/api/overview").json
    event = {"account":"upi-test","service":"upi-gateway","channel":"UPI","signal":"payment_velocity"}
    assert call(client, sensor, "/api/events", event).status_code == 201
    after = call(client, a, "/api/overview").json
    assert after["events"] == before["events"] + 1
    assert after["upi_events"] == before["upi_events"] + 1 and after["accounts"] == before["accounts"] + 1
    assert call(client, b, "/api/overview").json == other
    assert call(client, sensor, "/api/overview").status_code == 403


def test_tenant_scope_and_levels(env):
    app, c, t = env
    a, b = t["demo-bank-a analyst"], t["demo-bank-b analyst"]
    rows = call(c, a, "/api/incidents").json["incidents"]
    assert len(rows) == 1 and rows[0]["level"] == 3
    assert all(r["bank"] == "demo-bank-a" for r in rows)
    incident = rows[0]["id"]
    assert call(c, b, "/api/incidents/" + incident).status_code == 404
    assert call(c, b, "/api/incidents/" + incident + "/proposals", {"action":"review_service"}).status_code == 404
    sensor = t["demo-bank-a sensor"]
    first = call(c, sensor, "/api/events", {"account":"x","service":"identity","channel":"IDENTITY",
                                          "signal":"failed_auth","indicator":"new-cluster"})
    second = call(c, sensor, "/api/events", {"account":"y","service":"identity","channel":"IDENTITY",
                                           "signal":"failed_auth","indicator":"new-cluster"})
    assert first.json["level"] == 1 and second.json["level"] == 2
    assert first.json["incident"] == second.json["incident"]


def test_approval_and_rollback(env):
    app, c, t = env
    analyst, approver, responder = (t["demo-bank-a " + r] for r in ("analyst","approver","responder"))
    incident = call(c, analyst, "/api/incidents").json["incidents"][0]["id"]
    assert call(c, analyst, "/api/incidents/"+incident+"/proposals", {"action":"step_up_auth"}).status_code == 400
    p = call(c, analyst, "/api/incidents/"+incident+"/proposals", {"action":"review_service"}).json["id"]
    assert call(c, responder, "/api/proposals/"+p+"/simulate", {}).status_code == 409
    assert call(c, analyst, "/api/proposals/"+p+"/approve", {}).status_code == 403
    assert call(c, t["demo-bank-b approver"], "/api/proposals/"+p+"/approve", {}).status_code == 404
    assert call(c, approver, "/api/proposals/"+p+"/approve", {}).status_code == 200
    assert call(c, responder, "/api/proposals/"+p+"/simulate", {}).json["bank_action"] is False
    assert call(c, responder, "/api/proposals/"+p+"/rollback", {}).status_code == 200
    assert call(c, approver, "/api/incidents/"+incident+"/close", {}).status_code == 409
    rec = call(c, analyst, "/api/incidents/"+incident+"/recovery",
               {"backup_check":"backup-1","service_validation":"check-1","monitoring_check":"monitor-1"}).json["id"]
    assert call(c, approver, "/api/recovery/"+rec+"/verify", {}).status_code == 200
    assert call(c, approver, "/api/incidents/"+incident+"/close", {}).status_code == 200
    logs = call(c, t["demo-bank-a auditor"], "/api/audit").json["audit"]
    assert {"response.propose","response.approve","response.simulate","response.rollback","incident.close",
            "recovery.record","recovery.verify"} <= {r["action"] for r in logs}
    assert call(c, analyst, "/api/incidents/"+incident+"/timeline").json["timeline"]


def test_same_subject_cannot_approve(env):
    app, c, t = env
    token = "test-independent-token-" + "a"*32
    with app.extensions["global_engine"].begin() as conn:
        conn.execute(insert(s.credentials).values(digest=s.digest(token),bank="demo-bank-a",
                     subject="analyst",role="approver",active=True,expires=time.time()+100))
    a = t["demo-bank-a analyst"]
    incident = call(c,a,"/api/incidents").json["incidents"][0]["id"]
    p = call(c,a,"/api/incidents/"+incident+"/proposals",{"action":"review_service"}).json["id"]
    assert call(c,token,"/api/proposals/"+p+"/approve",{}).status_code == 409


def test_validation_expiry_and_revocation(env):
    app, c, t = env
    sensor = t["demo-bank-a sensor"]
    for body in ({}, {"account":"x","service":"s","channel":[],"signal":"failed_auth"},
                 {"account":"x","service":"s","channel":"API","signal":"failed_auth","bank":"demo-bank-b"}):
        assert call(c,sensor,"/api/events",body).status_code == 400
    assert c.get("/api/incidents").status_code == 401
    with app.extensions["global_engine"].begin() as conn:
        conn.execute(update(s.credentials).where(s.credentials.c.digest == s.digest(sensor)).values(expires=0))
    assert call(c,sensor,"/api/whoami").status_code == 401
    assert c.get("/").status_code == 200


def test_stale_policy_rechecked(env):
    app, c, t = env
    a, sensor, approver = (t["demo-bank-a "+r] for r in ("analyst","sensor","approver"))
    e = {"account":"one","service":"new-service","channel":"API","signal":"failed_auth","indicator":"new-ind"}
    incident = call(c,sensor,"/api/events",e).json["incident"]
    p = call(c,a,"/api/incidents/"+incident+"/proposals",{"action":"step_up_auth"}).json["id"]
    call(c,sensor,"/api/events",dict(e,account="two"))
    assert call(c,approver,"/api/proposals/"+p+"/approve",{}).status_code == 409


def test_signed_telemetry_replay_and_conflict(env):
    app, c, t = env
    token = t["demo-bank-a sensor"]
    nonce = "request-0123456789"
    stamp = str(int(time.time()))
    body = json.dumps({"account":"x","service":"svc","channel":"API","signal":"failed_auth"}).encode()
    def send(payload, signature=None):
        hashed = hashlib.sha256(payload).hexdigest()
        sig = hmac.new(token.encode(), f"{stamp}.{nonce}.{hashed}".encode(), hashlib.sha256).hexdigest()
        return c.post("/api/telemetry", data=payload, content_type="application/json",
            headers={"Authorization":"Bearer "+token,"X-Sentinel-Timestamp":stamp,
                     "Idempotency-Key":nonce,"X-Sentinel-Signature":signature or sig})
    assert send(body, "0"*64).status_code == 401
    first = send(body)
    assert first.status_code == 201 and send(body).json == first.json
    assert send(body.replace(b'"x"',b'"y"')).status_code == 409


def test_assessment_evidence_and_stale_recovery(env):
    app, c, t = env
    a, b, sensor = (t["demo-bank-a "+r] for r in ("analyst","approver","sensor"))
    incident = call(c,a,"/api/incidents").json["incidents"][0]["id"]
    detail = call(c,a,"/api/incidents/"+incident).json
    assert any(x["category"] == "ddos_suspected" for x in detail["assessments"])
    checks = {"backup_check":"b1","service_validation":"s1","monitoring_check":"m1"}
    rec = call(c,a,"/api/incidents/"+incident+"/recovery",checks).json["id"]
    call(c,sensor,"/api/events",{"account":"new","service":"payment-gateway","channel":"API",
                               "signal":"service_error","indicator":"sim-cluster"})
    assert call(c,b,"/api/recovery/"+rec+"/verify",{}).status_code == 409
    rec2 = call(c,a,"/api/incidents/"+incident+"/recovery",checks).json["id"]
    assert call(c,b,"/api/recovery/"+rec2+"/verify",{}).status_code == 200


def test_schema_upgrade_from_v1(env):
    app, c, t = env
    engine = app.extensions["global_engine"]
    with engine.begin() as conn:
        s.receipts.drop(conn)
        s.recovery.drop(conn)
        s.intelligence.drop(conn)
        s.notifications.drop(conn)
        conn.execute(s.update(s.versions).values(version=1))
    assert app.test_cli_runner().invoke(args=["init-db"]).exit_code == 0
    with engine.connect() as conn:
        assert conn.execute(select(s.versions.c.version)).scalar_one() == 2
    assert call(c,t["demo-bank-a analyst"],"/api/incidents").status_code == 200


def test_intelligence_isolation_and_notification_ack(env):
    app, c, t = env
    token = "test-intel-token-" + "b"*32
    with app.extensions["global_engine"].begin() as conn:
        conn.execute(insert(s.credentials).values(digest=s.digest(token),bank="demo-bank-a",
                     subject="approved-feed",role="intel",active=True,expires=time.time()+100))
    body = {"indicator":"sim-cluster","confidence":"high","expires":time.time()+600}
    assert call(c,token,"/api/intelligence",body).status_code == 201
    a,b = t["demo-bank-a analyst"], t["demo-bank-b analyst"]
    ia = call(c,a,"/api/incidents").json["incidents"][0]["id"]
    ib = call(c,b,"/api/incidents").json["incidents"][0]["id"]
    assert call(c,a,"/api/incidents/"+ia).json["intelligence"]
    assert not call(c,b,"/api/incidents/"+ib).json["intelligence"]
    n = call(c,a,"/api/notifications").json["notifications"][0]["id"]
    assert call(c,a,"/api/notifications/"+n+"/ack",{}).status_code == 403
    assert call(c,t["demo-bank-b responder"],"/api/notifications/"+n+"/ack",{}).status_code == 404
    assert call(c,t["demo-bank-a responder"],"/api/notifications/"+n+"/ack",{}).status_code == 200



def test_takeover_explained_and_report_restricted(env):
    app, client, tokens = env
    analyst, auditor, sensor = (tokens["demo-bank-a " + r] for r in ("analyst", "auditor", "sensor"))
    for signal in ("failed_auth", "new_device", "session_anomaly"):
        r = call(client, sensor, "/api/events", {"account": "acct-t", "service": "login", "channel": "IDENTITY",
                 "signal": signal, "indicator": "dev-t"})
    path = "/api/incidents/" + r.get_json()["incident"]
    found = call(client, analyst, path).get_json()["assessments"][0]
    assert found["category"] == "account_takeover" and found["why"] and found["next"]
    assert call(client, analyst, path + "/report").status_code == 403
    assert call(client, tokens["demo-bank-b auditor"], path + "/report").status_code == 404
    report = call(client, auditor, path + "/report").get_data(as_text=True)
    assert "SIMULATION ONLY" in report and "failed_auth" in report and "report.export" in report


def test_plaintext_connections_only_on_railway_private_network():
    def build(db, redis):
        return s.create_app({"DATABASE_URL": "postgresql+psycopg://u:p@%s/d" % db,
                           "REDIS_URL": redis, "DEV": False})
    build("postgres.railway.internal", "redis://:p@redis.railway.internal:6379")
    for db, redis in (("db.example.com", "redis://redis.railway.internal"),
                      ("postgres.railway.internal", "redis://redis.example.com"),
                      ("x.railway.internal.example.com", "redis://redis.railway.internal")):
        with pytest.raises(RuntimeError, match="Non-development"):
            build(db, redis)


def test_approver_rejects_and_roles_are_enforced(env):
    _, c, t = env
    analyst, approver, outsider = (t[n] for n in ("demo-bank-a analyst", "demo-bank-a approver", "demo-bank-b approver"))
    incident = call(c, analyst, "/api/incidents").json["incidents"][0]["id"]
    base = "/api/incidents/" + incident
    assert call(c, approver, base + "/proposals", {"action": "review_service"}).status_code == 403
    pid = call(c, analyst, base + "/proposals", {"action": "review_service"}).json["id"]
    for op in ("approve", "reject"):
        assert call(c, analyst, f"/api/proposals/{pid}/{op}", {}).status_code == 403
    assert call(c, analyst, "/api/proposals/pending").status_code == 403
    assert [p["id"] for p in call(c, approver, "/api/proposals/pending").json["proposals"]] == [pid]
    assert call(c, outsider, "/api/proposals/pending").json["proposals"] == []
    assert call(c, outsider, f"/api/proposals/{pid}/reject", {}).status_code == 404
    assert call(c, approver, f"/api/proposals/{pid}/reject", {}).json == {"status": "rejected"}
    for op in ("approve", "reject"):
        assert call(c, approver, f"/api/proposals/{pid}/{op}", {}).status_code == 409
    assert call(c, t["demo-bank-a responder"], f"/api/proposals/{pid}/simulate", {}).status_code == 409
    assert call(c, approver, "/api/proposals/pending").json["proposals"] == []
    actions = [r["action"] for r in call(c, analyst, base + "/timeline").json["timeline"]]
    assert "response.propose" in actions and "response.reject" in actions


def test_full_workflow_to_closure(env):
    app, c, t = env
    analyst, approver, responder = (t["demo-bank-a " + r] for r in ("analyst", "approver", "responder"))
    incident = call(c, analyst, "/api/incidents").json["incidents"][0]["id"]
    base = "/api/incidents/" + incident
    action = {"action": "review_service"}
    pid = call(c, analyst, base + "/proposals", action).json["id"]
    assert call(c, analyst, base + "/proposals", action).status_code == 409
    proposal = "/api/proposals/" + pid
    assert call(c, responder, proposal + "/approve", {}).status_code == 403
    assert call(c, approver, proposal + "/approve", {}).status_code == 200
    for other in (analyst, approver):
        assert call(c, other, proposal + "/simulate", {}).status_code == 403
    assert call(c, t["demo-bank-b responder"], proposal + "/simulate", {}).status_code == 404
    assert call(c, responder, base + "/proposals", action).status_code == 403
    assert call(c, responder, proposal + "/simulate", {}).status_code == 200
    assert call(c, responder, proposal + "/simulate", {}).status_code == 409
    assert call(c, approver, base + "/close", {}).status_code == 409
    assert call(c, responder, proposal + "/rollback", {}).status_code == 200
    assert call(c, approver, base + "/close", {}).status_code == 409
    assert call(c, analyst, base + "/recovery", {"backup_check": "bkp-1"}).status_code == 400
    checks = {"backup_check": "bkp-1", "service_validation": "svc-1", "monitoring_check": "mon-1"}
    assert call(c, responder, base + "/recovery", checks).status_code == 403
    rid = call(c, analyst, base + "/recovery", checks).json["id"]
    assert call(c, analyst, base + "/recovery", checks).status_code == 409
    assert call(c, approver, base + "/close", {}).status_code == 409
    assert call(c, responder, f"/api/recovery/{rid}/verify", {}).status_code == 403
    assert call(c, approver, f"/api/recovery/{rid}/verify", {}).status_code == 200
    assert call(c, responder, base + "/close", {}).status_code == 403
    assert call(c, approver, base + "/close", {}).status_code == 200
    assert call(c, approver, base + "/close", {}).status_code == 409
    rows = call(c, analyst, base + "/timeline").json["timeline"]
    seen = {(r["action"], r["role"], r["outcome"]) for r in rows}
    assert {("response.propose", "analyst", "pending"), ("response.approve", "approver", "approved"),
            ("response.simulate", "responder", "simulated"), ("response.rollback", "responder", "rolled_back"),
            ("recovery.record", "analyst", "pending"), ("recovery.verify", "approver", "verified"),
            ("incident.close", "approver", "closed")} <= seen
    assert sum(r["action"] == "response.simulate" for r in rows) == 1
