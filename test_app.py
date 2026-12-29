import os, tempfile
os.environ.update(SENTINEL_DEV="1", SENTINEL_DB=os.path.join(tempfile.mkdtemp(), "test.db"))
import app as s
c = s.app.test_client()
tok = lambda x: {"X-CSRF-Token": x.get("/api/csrf").get_json()["token"]}
post = lambda p, b={}: c.post("/api/" + p, json=b, headers=tok(c))
get = lambda: c.get("/api/dashboard").get_json()
assert post("login", {"password": s.PASSWORD}).status_code == 200
for n in ("normal", "takeover", "spray"):
    post("simulate/" + n)
d = get()
assert d["intact"] and max(e["score"] for e in d["events"]) <= 100
assert any("One IP on many accounts" in a["how"] for a in d["accounts"])
held = [e for e in d["events"] if e["status"] == "held"]
assert held and post(f"resolve/{held[0]['id']}", {"approve": False}).status_code == 200
assert get()["intact"] and get()["stats"]["Money rejected"] >= 90000
assert c.get("/api/report.pdf").data.startswith(b"%PDF")
post("tamper"); assert not get()["intact"]
post("reset"); assert get()["intact"] and not get()["events"]
print("ALL TESTS PASSED")
cu = s.app.test_client()
call = lambda p, b={}: cu.post("/api/" + p, json=b, headers=tok(cu))
login = lambda new: call("me/login", {"user": "asha", "password": s.CUSTOMER_PASSWORDS["asha"], "new_device": new})
assert cu.get("/api/me").status_code == 401
assert login(False).status_code == 200 and cu.get("/api/dashboard").status_code == 401
assert call("me/transfer", {"amount": 500, "payee": "rent"}).get_json()["status"] == "completed"
assert call("me/transfer", {"amount": -5, "payee": "rent"}).status_code == 400
assert login(True).status_code == 403  # London minutes after Delhi
post("login", {"password": s.PASSWORD}); post("reset")
assert login(True).status_code == 200
assert call("me/transfer", {"amount": 500, "payee": "rent"}).get_json()["status"] == "pending"
pid = cu.get("/api/me").get_json()["events"][0]["id"]
assert call(f"me/resolve/{pid}", {"approve": True}).status_code == 403
assert call(f"me/resolve/{pid}", {"approve": False}).status_code == 200
call("me/freeze", {"frozen": True})
assert call("me/transfer", {"amount": 1, "payee": "rent"}).status_code == 403
assert cu.get("/api/me/statement.csv").status_code == 200
print("CUSTOMER TESTS PASSED")
# restart keeps records and frozen state
import subprocess, sys
code = "import app as s; d = s.summary(); assert d['events'] and d['frozen'] == ['asha'] and d['intact']"
subprocess.run([sys.executable, "-c", code], check=True, capture_output=True)
print("RESTART TEST PASSED")
# Stage 1: roles, CSRF, MFA, audit
import base64, time, security
key = base64.b32encode(b"0123456789abcdefghij").decode()
s.db.execute("INSERT INTO staff(username,role,pw,totp) VALUES('soc','soc_analyst',?,?)",
             (s.generate_password_hash("long-test-password"), security.encrypt(key)))
s.db.execute("DELETE FROM fails"); s.db.commit()
c = s.app.test_client()
creds = {"username": "soc", "password": "long-test-password"}
assert post("login", creds).status_code == 401
creds["otp"] = security.totp(key, int(time.time() // 30))
assert post("login", creds).status_code == 200
assert c.get("/api/dashboard").status_code == 200 and c.get("/api/audit").status_code == 403
assert post("reset").status_code == 403
assert c.post("/api/logout", json={}).status_code == 403  # no CSRF token
assert post("login", creds).status_code == 401  # code cannot be replayed
assert security.verify(s.db, s.AUDIT_KEY)
s.db.execute("UPDATE audit SET actor='x' WHERE id=1"); s.db.commit()
assert not security.verify(s.db, s.AUDIT_KEY)
assert c.get("/health").status_code == 200
print("STAGE 1 TESTS PASSED")
# regressions: audit survives restart, reads do not flood it, unfreeze is limited
s.db.execute("DELETE FROM audit"); s.db.execute("DELETE FROM fails"); s.db.commit()
a = s.app.test_client()
tokens = lambda p, b: a.post("/api/" + p, json=b, headers=tok(a))
assert tokens("login", {"password": s.PASSWORD}).status_code == 200
for _ in range(5):
    assert a.get("/api/audit").status_code == 200 and a.get("/api/dashboard").get_json()["can_audit"]
assert len(s.rows("SELECT 1 FROM audit")) == 3
subprocess.run([sys.executable, "-c", "import app as s; assert s.security.verify(s.db, s.AUDIT_KEY)"], check=True, capture_output=True)
a = s.app.test_client()
assert tokens("me/login", {"user": "john", "password": s.CUSTOMER_PASSWORDS["john"]}).status_code == 200
assert [tokens("me/freeze", {"frozen": False, "password": "x"}).status_code for _ in range(6)] == [403] * 5 + [429]
assert tokens("me/transfer", {"amount": 10**400, "payee": "mother"}).status_code == 400
print("REGRESSION TESTS PASSED")

