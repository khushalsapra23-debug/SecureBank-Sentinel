"""SecureBank Sentinel: prototype on simulated data only."""
import csv, hashlib, json, math, os, random, secrets, threading, time
from datetime import timedelta
from flask import Flask, jsonify, request, send_file, session
from sklearn.ensemble import IsolationForest
from io import BytesIO, StringIO
from xml.sax.saxutils import escape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash
import security
from db import connect, dev_secrets

DEV = os.environ.get("SENTINEL_DEV") == "1"


dev_secrets()


def secret(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Set {name} (or SENTINEL_DEV=1 for local use)")
    return value


app = Flask(__name__)
app.secret_key = secret("SENTINEL_SECRET_KEY")
app.config.update(SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SECURE=not DEV, SESSION_REFRESH_EACH_REQUEST=False,
                  PERMANENT_SESSION_LIFETIME=timedelta(minutes=30), MAX_CONTENT_LENGTH=16384)
if os.environ.get("SENTINEL_PROXY") == "1":  # behind the host's single reverse proxy
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

PASSWORD = secret("SENTINEL_PASSWORD")
PASSWORD_HASH = generate_password_hash(PASSWORD)
LOCK = threading.RLock()

# user: (usual device, usual city, average amount, known payees)
USERS = {
    "asha": ("asha-phone", "Delhi", 2000, ["rent", "grocer"]),
    "ravi": ("ravi-phone", "Mumbai", 5000, ["school", "power"]),
    "meena": ("meena-laptop", "Chennai", 8000, ["supplier"]),
    "john": ("john-phone", "Pune", 3000, ["mother"]),
    "sara": ("sara-phone", "Jaipur", 4000, ["gym", "rent"]),
}

CUSTOMER_PASSWORDS = {u: secret(f"SENTINEL_PASSWORD_{u.upper()}") for u in USERS}
CUSTOMER_HASHES = {u: generate_password_hash(p) for u, p in CUSTOMER_PASSWORDS.items()}
OPENING_BALANCE = 250000

db = connect()

# Model learns normal transfers: [amount / average, new device, new payee]
random.seed(7)
model = IsolationForest(contamination=0.03, random_state=7).fit(
    [[random.uniform(0.2, 1.8), int(random.random() < .03), int(random.random() < .05)]
     for _ in range(1500)])

REQUIRE_MFA = not DEV
security.cipher()  # fail at startup on a missing or malformed key
ADMIN_TOTP = os.environ.get("SENTINEL_ADMIN_TOTP") or (None if DEV else secret("SENTINEL_ADMIN_TOTP"))
AUDIT_KEY = secret("SENTINEL_AUDIT_KEY")
if ADMIN_TOTP:
    security.totp(ADMIN_TOTP, 0)  # fail at startup, not at sign-in, if it is not base32
old = db.execute("SELECT pw FROM staff WHERE username='admin'").fetchone()
if old and not check_password_hash(old[0], PASSWORD):  # password changed: end old sessions
    db.execute("UPDATE staff SET ver=ver+1 WHERE username='admin'")
db.execute("INSERT INTO staff(username,role,pw,totp) VALUES('admin','super_admin',?,?) "
           "ON CONFLICT(username) DO UPDATE SET pw=excluded.pw, totp=excluded.totp",
           (PASSWORD_HASH, security.encrypt(ADMIN_TOTP) if ADMIN_TOTP else None))
db.commit()
policy = "policy " + hashlib.sha256(json.dumps([{r: sorted(p) for r, p in security.ROLES.items()},
                                                REQUIRE_MFA]).encode()).hexdigest()[:16]
seen = db.execute("SELECT action FROM audit WHERE actor='system' ORDER BY id DESC LIMIT 1").fetchone()
if not seen or seen[0] != policy:
    security.record(db, AUDIT_KEY, "system", policy, "local", 200)


def rows(sql, args=()):
    return [dict(r) for r in db.execute(sql, args)]


def write(sql, args=()):
    with LOCK:
        db.execute(sql, args)
        db.commit()


def is_frozen(user):
    with LOCK:
        return bool(rows("SELECT 1 FROM frozen WHERE user=?", (user,)))


def too_many(key, limit=5):
    with LOCK:
        return rows("SELECT COUNT(*) n FROM fails WHERE key=? AND ts>?",
                    (key, time.time() - 300))[0]["n"] >= limit


def limits(kind, name):
    """Per IP and account, per account (many IPs), per IP (many accounts)."""
    ip = request.remote_addr
    return [(f"{kind}|{ip}|{name}", 5), (f"{kind}|{name}", 20), (f"{kind}ip|{ip}", 30)]


def note_fail(key):
    write("DELETE FROM fails WHERE ts<=?", (time.time() - 300,))
    write("INSERT INTO fails VALUES(?,?)", (key, time.time()))


def digest(prev, e):
    keys = ("ts", "user", "kind", "ip", "device", "city", "amount", "payee",
            "score", "action", "reasons")
    return hashlib.sha256((prev + json.dumps([e[k] for k in keys])).encode()).hexdigest()


def first_status(kind, action):
    if kind == "transfer":
        return {"allow": "completed", "verify": "pending", "block": "held"}[action]
    if action == "block":
        return "blocked"
    if kind == "login_fail":
        return "failed"
    return "challenged" if action == "verify" else "allowed"


def analyse(e):
    device, city, average, payees = USERS[e["user"]]
    since = e["ts"] - 600
    hits = []
    fails = rows("SELECT COUNT(*) n FROM events WHERE user=? AND kind='login_fail' AND ts>?",
                 (e["user"], since))[0]["n"] + (e["kind"] == "login_fail")
    tried = {r["user"] for r in rows(
        "SELECT user FROM events WHERE ip=? AND ts>? AND (kind='login_fail' OR score>=40)",
        (e["ip"], since))}
    if e["kind"] == "login_fail" or e["device"] != device:
        tried.add(e["user"])
    if fails >= 3:
        hits.append(("Password guessing", 30))
    if len(tried) >= 3:
        hits.append(("One IP on many accounts", 40))
    if e["device"] != device:
        hits.append(("Unknown device", 25))
    if e["city"] != city:
        hits.append(("New city", 20))
    last = rows("SELECT city FROM events WHERE user=? AND kind!='login_fail' AND ts>? "
                "ORDER BY id DESC LIMIT 1", (e["user"], since))
    if last and last[0]["city"] != e["city"]:
        hits.append(("Impossible travel", 25))
    if e["device"] != device and rows(
            "SELECT 1 FROM events WHERE ip=? AND action='block' LIMIT 1", (e["ip"],)):
        hits.append(("IP already blocked", 40))
    if e["kind"] == "transfer":
        new_payee = e["payee"] not in payees
        ratio = e["amount"] / average
        if new_payee:
            hits.append(("New payee", 20))
        if ratio > 5:
            hits.append((f"Amount {ratio:.0f}x usual", 25))
        if model.predict([[ratio, int(e["device"] != device), int(new_payee)]])[0] == -1:
            hits.append(("ML: unusual transfer", 15))
    score = min(100, sum(p for _, p in hits))
    action = "block" if score >= 70 else "verify" if score >= 40 else "allow"
    return score, action, ", ".join(f"{name} +{p}" for name, p in hits)


def ingest(user, kind, ip, device, city, amount=0, payee=""):
    with LOCK:
        e = dict(ts=time.time(), user=user, kind=kind, ip=ip, device=device,
                 city=city, amount=float(amount), payee=payee)
        e["score"], e["action"], e["reasons"] = analyse(e)
        e["status"] = first_status(kind, e["action"])
        prev = rows("SELECT hash FROM events ORDER BY id DESC LIMIT 1")
        e["hash"] = digest(prev[0]["hash"] if prev else "", e)
        db.execute(f"INSERT INTO events({','.join(e)}) VALUES({','.join('?' * len(e))})",
                   list(e.values()))
        db.commit()
        return e


def simulate(name):
    bad_ip = f"203.0.113.{random.randint(2, 250)}"  # documentation-only IP range
    if name == "normal":
        for user, (device, city, avg, payees) in USERS.items():
            ip = f"10.0.0.{list(USERS).index(user) + 1}"
            ingest(user, "login_ok", ip, device, city)
            ingest(user, "transfer", ip, device, city,
                   round(avg * random.uniform(.5, 1.3)), random.choice(payees))
    elif name == "takeover":
        user = random.choice(list(USERS))
        for kind in ["login_fail"] * 4 + ["login_ok"]:
            ingest(user, kind, bad_ip, "unknown-pc", "London")
        ingest(user, "transfer", bad_ip, "unknown-pc", "London", 90000, "mule-account")
    elif name == "spray":
        for user in USERS:
            ingest(user, "login_fail", bad_ip, "bot", "Unknown")


NEEDS = {"run": "simulate", "resolve": "decide", "reset": "destroy", "tamper": "destroy",
         "dashboard": "view", "report": "view", "audit_log": "audit"}
LOGINS = ("/api/login", "/api/me/login")


@app.before_request
def guard():
    path = request.path
    if request.method == "POST" and not request.is_json:
        return jsonify(error="JSON only"), 415
    if request.method == "POST" and not isinstance(request.get_json(silent=True), dict):
        return jsonify(error="Send a JSON object"), 400
    if not path.startswith("/api/") or path == "/api/csrf":
        return
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin and origin != request.host_url.rstrip("/"):
            return jsonify(error="Cross-site request refused"), 403
        sent = request.headers.get("X-CSRF-Token", "")
        if not secrets.compare_digest(sent.encode(), session.get("csrf", "-").encode()):
            return jsonify(error="Refresh the page and try again"), 403
    if path in LOGINS:
        return
    with LOCK:
        if session.get("sid") and rows("SELECT 1 FROM revoked WHERE sid=?", (session["sid"],)):
            session.clear()
    if path == "/api/logout":
        return
    if path.startswith("/api/me"):
        return None if session.get("user") else (jsonify(error="Sign in first"), 401)
    with LOCK:  # read on every request, so disabling an account takes effect at once
        staff = rows("SELECT role FROM staff WHERE username=? AND active=1 AND ver=?",
                     (session.get("admin"), session.get("ver")))
    if not staff:
        return jsonify(error="Sign in first"), 401
    need = NEEDS.get(request.endpoint)
    if request.endpoint in ("run", "reset", "tamper") and not (DEV or os.environ.get("SENTINEL_DEMO") == "1"):
        return jsonify(error="Demo controls are disabled"), 403
    if need not in security.ROLES.get(staff[0]["role"], ()):
        return jsonify(error="Your role does not allow this"), 403
    if need in ("view", "audit") and need not in session.get("seen", []):
        session["seen"] = session.get("seen", []) + [need]
        with LOCK:
            security.record(db, AUDIT_KEY, session["admin"], "first read " + path, request.remote_addr, 200)


@app.after_request
def audit_and_headers(response):
    if request.method == "POST" or response.status_code == 403 or request.path in (
            "/api/report.pdf", "/api/me/statement.csv"):
        actor = session.get("admin") or session.get("user") or "anonymous"
        with LOCK:
            security.record(db, AUDIT_KEY, actor, request.path, request.remote_addr, response.status_code)
    response.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
    return response


@app.get("/health")
def health():
    with LOCK:
        db.execute("SELECT 1")
    return jsonify(ok=True)


@app.get("/api/csrf")
def csrf():
    return jsonify(token=session.setdefault("csrf", secrets.token_hex(16)))


@app.get("/api/audit")
def audit_log():
    with LOCK:
        return jsonify(intact=security.verify(db, AUDIT_KEY),
                       entries=rows("SELECT ts,actor,action,ip,status FROM audit ORDER BY id DESC LIMIT 50"))


@app.get("/")
def home():
    return send_file("index.html")


@app.post("/api/login")
def login():
    name = str(request.json.get("username") or "admin").strip().lower()[:40]
    keys = limits("staff", name)
    with LOCK:
        if any(too_many(*k) for k in keys):
            return jsonify(error="Too many attempts. Wait 5 minutes."), 429
        found = rows("SELECT * FROM staff WHERE username=? AND active=1", (name,))
        good = check_password_hash(found[0]["pw"] if found else PASSWORD_HASH,
                                   str(request.json.get("password", "")))
        if not (found and good and security.use_code(db, found[0], str(request.json.get("otp", "")), REQUIRE_MFA)):
            for k, _ in keys:
                note_fail(k)
            return jsonify(error="Wrong sign-in details"), 401
    session.clear()
    session.permanent = True
    session.update(admin=name, ver=found[0]["ver"], sid=secrets.token_hex(16), csrf=secrets.token_hex(16))
    return jsonify(ok=True)


@app.post("/api/simulate/<name>")
def run(name):
    simulate(name)
    return jsonify(ok=True)


@app.post("/api/resolve/<int:event_id>")
def resolve(event_id):
    status = "released" if request.json.get("approve") else "rejected"
    with LOCK:
        found = rows("SELECT status FROM events WHERE id=?", (event_id,))
        current = found[0]["status"] if found else None
        if current not in ("pending", "held"):
            return jsonify(error="Nothing to decide"), 409
        owner = rows("SELECT user FROM events WHERE id=?", (event_id,))[0]["user"]
        if status == "released" and (current == "pending" or is_frozen(owner)):
            return jsonify(error="Only the customer can confirm this, or the account is frozen"), 409
        decide(event_id, status)
    return jsonify(ok=True)


def decide(event_id, status):
    with LOCK:
        prev = rows("SELECT hash FROM decisions ORDER BY id DESC LIMIT 1")
        ts = time.time()
        h = decision_hash(prev[0]["hash"] if prev else "", event_id, ts, status)
        db.execute("INSERT INTO decisions(event_id,ts,status,hash) VALUES(?,?,?,?)",
                   (event_id, ts, status, h))
        db.execute("UPDATE events SET status=? WHERE id=?", (status, event_id))
        db.commit()


def decision_hash(prev, event_id, ts, status):
    return hashlib.sha256((prev + json.dumps([event_id, ts, status])).encode()).hexdigest()


def summary():
    with LOCK:
        events = rows("SELECT * FROM events ORDER BY id")
        decisions = rows("SELECT * FROM decisions ORDER BY id")
        reports = rows("SELECT * FROM reports ORDER BY ts DESC")
        frozen = [r["user"] for r in rows("SELECT user FROM frozen ORDER BY user")]
    intact, prev, latest = True, "", {}
    for d in decisions:
        intact = intact and decision_hash(prev, d["event_id"], d["ts"], d["status"]) == d["hash"]
        prev, latest[d["event_id"]] = d["hash"], d["status"]
    prev = ""
    accounts = {u: {"user": u, "alerts": 0, "peak": 0, "how": set(), "ips": set(),
                    "held": 0, "stopped": 0} for u in USERS}
    ips = {}
    for e in events:
        expected = latest.get(e["id"], first_status(e["kind"], e["action"]))
        intact = intact and digest(prev, e) == e["hash"] and e["status"] == expected
        prev = e["hash"]
        ip = ips.setdefault(e["ip"], {"ip": e["ip"], "accounts": set(), "attempts": 0, "peak": 0})
        a = accounts[e["user"]]
        if e["score"] < 40:
            continue
        ip["accounts"].add(e["user"])
        ip["attempts"] += 1
        ip["peak"] = max(ip["peak"], e["score"])
        a["alerts"] += 1
        a["peak"] = max(a["peak"], e["score"])
        a["how"].update(r.rsplit(" +", 1)[0] for r in e["reasons"].split(", "))
        a["ips"].add(e["ip"])
        if e["kind"] == "transfer":
            if e["status"] in ("held", "pending"):
                a["held"] += e["amount"]
            elif e["status"] == "rejected":
                a["stopped"] += e["amount"]
    for a in accounts.values():
        a["how"], a["ips"] = sorted(a["how"]), sorted(a["ips"])
    bad_ips = [{**i, "accounts": sorted(i["accounts"]),
                "reputation": "Malicious" if i["peak"] >= 70 else "Suspicious"}
               for i in ips.values() if i["attempts"]]
    ranked = sorted(accounts.values(), key=lambda a: -a["peak"])
    return dict(
        reports=reports, frozen=frozen, events=events[::-1], intact=intact, accounts=ranked, ips=bad_ips,
        stats={"Threats detected": sum(a["alerts"] for a in ranked),
               "Accounts at risk": sum(a["peak"] >= 40 for a in ranked),
               "Money waiting for a decision": sum(a["held"] for a in ranked),
               "Money rejected": sum(a["stopped"] for a in ranked)})


@app.get("/api/dashboard")
def dashboard():
    with LOCK:
        role = rows("SELECT role FROM staff WHERE username=?", (session["admin"],))[0]["role"]
    return jsonify({**summary(), "can_audit": "audit" in security.ROLES[role]})


@app.post("/api/reset")
def reset():
    with LOCK:
        db.execute("DELETE FROM events")
        db.execute("DELETE FROM decisions")
        db.commit()
        for table in ("frozen", "reports", "fails"):
            db.execute(f"DELETE FROM {table}")
        db.commit()
    return jsonify(ok=True)


@app.post("/api/tamper")
def tamper():
    """Demo only: edit a record behind the log's back."""
    with LOCK:
        db.execute("UPDATE events SET amount=amount+1 WHERE id=(SELECT MAX(id) FROM events)")
        db.commit()
    return jsonify(ok=True)


@app.get("/api/report.pdf")
def report():
    data, style, out = summary(), getSampleStyleSheet(), BytesIO()
    def p(text, kind="BodyText"):
        return Paragraph(escape(str(text)), style[kind])
    story = [p("SecureBank Sentinel incident report (simulated data)", "Title"),
             p(time.strftime("Generated %d %b %Y %H:%M")),
             p("Audit log: " + ("intact" if data["intact"] else "TAMPERED"))]
    story += [p(f"{k}: {v:,.0f}") for k, v in data["stats"].items()]
    story.append(p("Accounts", "Heading2"))
    story += [p(f"{a['user']}: peak {a['peak']}/100, {a['alerts']} alerts, "
                f"{', '.join(a['how'])}. IPs: {', '.join(a['ips'])}")
              for a in data["accounts"] if a["alerts"]]
    story.append(p("Timeline", "Heading2"))
    story += [p(f"{time.strftime('%H:%M:%S', time.localtime(e['ts']))} {e['user']} {e['kind']} "
                f"Rs {e['amount']:,.0f}, risk {e['score']}, {e['status']}. {e['reasons']}")
              for e in data["events"][::-1]]
    SimpleDocTemplate(out).build(story)
    out.seek(0)
    return send_file(out, mimetype="application/pdf", as_attachment=True,
                     download_name="incident-report.pdf")


# ---------- Customer portal ----------
def fail(message, code=400):
    return jsonify(error=message), code


def mine(user):
    with LOCK:
        return rows("SELECT * FROM events WHERE user=? ORDER BY id DESC", (user,))


def available(user):
    return OPENING_BALANCE - sum(e["amount"] for e in mine(user) if e["kind"] == "transfer"
                                 and e["status"] in ("completed", "released", "pending", "held"))


@app.post("/api/logout")
def logout():
    if session.get("sid"):
        write("INSERT OR IGNORE INTO revoked VALUES(?)", (session["sid"],))
    session.clear()
    return jsonify(ok=True)


@app.post("/api/me/login")
def customer_login():
    body, ip = request.json, request.remote_addr
    user = str(body.get("user", "")).strip().lower()
    keys = limits("user", user[:40])
    if any(too_many(*k) for k in keys):
        return fail("Too many attempts. Wait 5 minutes.", 429)
    usual = USERS.get(user)
    # Demo only: the sign-in form chooses which device and city to simulate.
    new = bool(body.get("new_device"))
    device, city = ("unknown-pc", "London") if new or not usual else usual[:2]
    good = check_password_hash(CUSTOMER_HASHES.get(user, PASSWORD_HASH),
                               str(body.get("password", ""))) and usual is not None
    if not good:
        for k, _ in keys:
            note_fail(k)
        if usual:
            ingest(user, "login_fail", ip, device, city)
        return fail("Wrong username or password", 401)
    if ingest(user, "login_ok", ip, device, city)["action"] == "block":
        return fail("Sign-in blocked for your safety. Contact the bank.", 403)
    session.clear()
    session.permanent = True
    session.update(user=user, new=new, sid=secrets.token_hex(16), csrf=secrets.token_hex(16))
    return jsonify(ok=True)


@app.get("/api/me")
def me():
    user = session["user"]
    events = mine(user)
    keys = ("id", "ts", "kind", "city", "device", "amount", "payee", "status")
    return jsonify(
        user=user, balance=available(user), frozen=is_frozen(user),
        trusted=not session["new"], payees=USERS[user][3],
        events=[{**{k: e[k] for k in keys},
                 "why": [r.rsplit(" +", 1)[0] for r in e["reasons"].split(", ") if r]}
                for e in events],
        reported=[r["event_id"] for r in rows(
            "SELECT event_id FROM reports WHERE user=?", (user,))])


@app.post("/api/me/transfer")
def transfer():
    user, body = session["user"], request.json
    payee = str(body.get("payee", "")).strip().lower()
    try:
        amount = round(float(body.get("amount")), 2)
    except (TypeError, ValueError, OverflowError):
        return fail("Enter an amount")
    if not (math.isfinite(amount) and amount > 0):
        return fail("Enter an amount above zero")
    if not 0 < len(payee) <= 40:
        return fail("Enter who to pay (up to 40 characters)")
    with LOCK:
        if is_frozen(user):
            return fail("Your account is frozen", 403)
        if amount > available(user):
            return fail("Not enough money available")
        device, city = ("unknown-pc", "London") if session["new"] else USERS[user][:2]
        e = ingest(user, "transfer", request.remote_addr, device, city, amount, payee)
    return jsonify(status=e["status"])


@app.post("/api/me/resolve/<int:event_id>")
def customer_resolve(event_id):
    user, approve = session["user"], bool(request.json.get("approve"))
    with LOCK:
        e = next((e for e in mine(user) if e["id"] == event_id), None)
        if not e or e["status"] not in ("pending", "held"):
            return fail("Nothing to decide", 409)
        if approve and (e["status"] != "pending" or session["new"] or is_frozen(user)):
            return fail("Confirm from your usual device, on an account that is not frozen", 403)
        decide(event_id, "released" if approve else "rejected")
    return jsonify(ok=True)


@app.post("/api/me/freeze")
def freeze():
    user = session["user"]
    if request.json.get("frozen"):
        write("INSERT OR IGNORE INTO frozen VALUES(?)", (user,))
    elif too_many(f"unfreeze|{user}"):
        return fail("Too many attempts. Wait 5 minutes.", 429)
    elif session["new"] or not check_password_hash(
            CUSTOMER_HASHES[user], str(request.json.get("password", ""))):
        note_fail(f"unfreeze|{user}")
        return fail("Unfreeze from your usual device with your correct password", 403)
    else:
        write("DELETE FROM frozen WHERE user=?", (user,))
    return jsonify(ok=True)


@app.post("/api/me/report")
def customer_report():
    user, body = session["user"], request.json
    note = str(body.get("note", "")).strip()[:300]
    event_id = body.get("event_id")
    if not any(e["id"] == event_id for e in mine(user)):
        return fail("Choose one of your own transactions")
    with LOCK:
        write("INSERT OR IGNORE INTO reports VALUES(?,?,?,?)", (user, event_id, note, time.time()))
    return jsonify(ok=True)


@app.get("/api/me/statement.csv")
def statement():
    out = StringIO()
    w = csv.writer(out)
    w.writerow(["Date", "Paid to", "Amount (INR)", "Status"])
    for e in mine(session["user"]):
        if e["kind"] == "transfer":
            payee = e["payee"]
            if payee.startswith(("=", "+", "-", "@")):
                payee = "'" + payee  # stop spreadsheet formula injection
            w.writerow([time.strftime("%d %b %Y %H:%M", time.localtime(e["ts"])),
                        payee, e["amount"], e["status"]])
    return app.response_class(out.getvalue(), mimetype="text/csv",
                              headers={"Content-Disposition": "attachment; filename=statement.csv"})


if __name__ == "__main__":  # local only; production runs under Gunicorn
    app.run(host="127.0.0.1", port=5000, debug=False)

