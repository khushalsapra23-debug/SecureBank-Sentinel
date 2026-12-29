import base64, json, os, subprocess, sys, tempfile, time
from cryptography.fernet import Fernet
d = tempfile.mkdtemp()
os.environ.update(SENTINEL_DEV="1", SENTINEL_DB=d + "/t.db", SENTINEL_AUDIT_KEY="k" * 32,
                  SENTINEL_MFA_KEY=Fernet.generate_key().decode())
import app as s, security

def cli(*args, stdin=""):
    return subprocess.run([sys.executable, "manage.py", *args], input=stdin, capture_output=True,
                          text=True, start_new_session=True)

def client():
    c = s.app.test_client()
    c.send = lambda p, b={}, **h: c.post("/api/" + p, json=b, headers={
        "X-CSRF-Token": c.get("/api/csrf").get_json()["token"], **h})
    return c

def clear():
    s.write("DELETE FROM fails")

s.REQUIRE_MFA = True
made = cli("create", "soc", "soc_analyst", stdin="long-test-password\n")
key = made.stdout.split()[-1]
assert made.returncode == 0 and key not in s.rows("SELECT totp FROM staff WHERE username='soc'")[0]["totp"]
c = client()
assert c.send("login", {"password": s.PASSWORD}).status_code == 401  # MFA mandatory, admin has none
creds = {"username": "soc", "password": "long-test-password", "otp": security.totp(key, int(time.time() // 30))}
assert c.post("/api/login", json=creds).status_code == 403  # login CSRF
assert c.send("login", creds, Origin="https://evil.example").status_code == 403
assert c.send("login", creds).status_code == 200
assert client().send("login", creds).status_code == 401  # replay
# privilege escalation
for path in ("reset", "tamper", "simulate/normal", "resolve/1"):
    assert c.send(path, {"role": "super_admin"}).status_code == 403, path
assert c.get("/api/audit").status_code == 403
public = {"login", "customer_login", "logout", "csrf"}
for r in s.app.url_map.iter_rules():
    if r.rule.startswith("/api/") and not r.rule.startswith("/api/me") and r.endpoint not in public:
        assert r.endpoint in s.NEEDS, r.rule
assert c.post("/api/reset", json={}).status_code == 403  # CSRF
# revocation: stolen cookie after logout, then after CLI disable
def steal(c):
    other = s.app.test_client()
    other.set_cookie("session", c.get_cookie("session").value)
    return other
stolen = steal(c)
assert stolen.get("/api/dashboard").status_code == 200
c.send("logout")
assert stolen.get("/api/dashboard").status_code == 401
s.write("UPDATE staff SET last_step=0")
creds["otp"] = security.totp(key, int(time.time() // 30))
assert c.send("login", creds).status_code == 200
assert cli("disable", "soc").returncode == 0
assert c.get("/api/dashboard").status_code == 401
# abuse: per IP+account, then per account across IPs
clear()
bad = {"username": "soc", "password": "no"}
assert [client().send("login", bad).status_code for _ in range(6)] == [401] * 5 + [429]
clear()
codes = []
for i in range(21):
    x = client(); x.environ_base["REMOTE_ADDR"] = f"10.1.1.{i}"
    codes.append(x.send("login", bad).status_code)
assert codes == [401] * 20 + [429]
# audit: CLI entries, tail deletion, edit
assert s.rows("SELECT 1 FROM audit WHERE action='staff disable soc'")
open(d + "/a.json", "w").write(cli("anchor").stdout)
assert cli("verify", d + "/a.json").returncode == 0
s.write("DELETE FROM audit WHERE id>(SELECT MAX(id)-2 FROM audit)")
assert security.verify(s.db, s.AUDIT_KEY) and cli("verify", d + "/a.json").returncode == 1
s.write("UPDATE audit SET actor='x' WHERE id=1")
assert not security.verify(s.db, s.AUDIT_KEY)
assert subprocess.run([sys.executable, "-c", "import sys, manage; assert 'app' not in sys.modules and 'sklearn' not in sys.modules"]).returncode == 0
print("SECURITY TESTS PASSED")

