"""Staff roles, TOTP MFA and an HMAC-chained audit log."""
import base64, hashlib, hmac, json, os, struct, time
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken, MultiFernet

ROLES = {
    "super_admin": {"view", "decide", "simulate", "destroy", "audit"},
    "ciso": {"view", "audit"},
    "soc_analyst": {"view"},
    "fraud_officer": {"view", "decide"},
    "security_admin": {"view", "simulate", "audit"},
}


def migrate(db):
    for f in sorted(Path(__file__).with_name("migrations").glob("*.sql")):
        if int(f.name[:3]) > db.execute("PRAGMA user_version").fetchone()[0]:
            db.executescript(f"BEGIN IMMEDIATE;{f.read_text()}PRAGMA user_version={int(f.name[:3])};COMMIT;")


def cipher():
    """Keys come from the environment, newest first; old keys only decrypt."""
    return MultiFernet([Fernet(k) for k in os.environ["SENTINEL_MFA_KEY"].split(",")])


def encrypt(value):
    return cipher().encrypt(value.encode()).decode()


def totp(secret, step):
    d = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"


def use_code(db, row, code, required):
    """Accept a current code once. Fails closed on a missing or unreadable secret."""
    if not row["totp"]:
        return not required
    try:
        secret = cipher().decrypt(row["totp"].encode()).decode()
    except InvalidToken:
        return False
    now = int(time.time() // 30)
    for step in (now - 1, now, now + 1):
        if step > row["last_step"] and hmac.compare_digest(totp(secret, step).encode(), code.encode()):
            used = db.execute("UPDATE staff SET last_step=? WHERE username=? AND last_step<?",
                              (step, row["username"], step)).rowcount
            db.commit()
            return used == 1
    return False


def mac(key, prev, row):
    return hmac.new(key.encode(), (prev + json.dumps(row)).encode(), hashlib.sha256).hexdigest()


def record(db, key, actor, action, ip, status):
    if not db.in_transaction:  # an open write already holds the lock
        db.execute("BEGIN IMMEDIATE")  # web and CLI must not fork the chain
    try:
        last = db.execute("SELECT mac FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        row = [time.time(), actor, action, ip, status]
        db.execute("INSERT INTO audit(ts,actor,action,ip,status,mac) VALUES(?,?,?,?,?,?)",
                   row + [mac(key, last[0] if last else "", row)])
        db.commit()
    except Exception:
        db.rollback()
        raise


def verify(db, key):
    prev = ""
    for r in db.execute("SELECT ts,actor,action,ip,status,mac FROM audit ORDER BY id"):
        if not hmac.compare_digest(mac(key, prev, list(r)[:5]), r[5]):
            return False
        prev = r[5]
    return True


def anchor(db, key):
    """A signed checkpoint. Store it somewhere the app and database admins cannot change."""
    last = db.execute("SELECT id,mac FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    data = [last[0], last[1], time.time()] if last else [0, "", time.time()]
    return {"data": data, "sig": mac(key, "anchor", data)}


def check_anchor(db, key, a):
    if not hmac.compare_digest(mac(key, "anchor", a["data"]), a["sig"]) or not verify(db, key):
        return False
    row = db.execute("SELECT mac FROM audit WHERE id=?", (a["data"][0],)).fetchone()
    return a["data"][0] == 0 or bool(row) and row[0] == a["data"][1]

