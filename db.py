"""Database connection and schema. Imports nothing from the web app."""
import json, os, secrets, sqlite3
from pathlib import Path
from cryptography.fernet import Fernet
import security

BASE = """
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts REAL, user TEXT, kind TEXT, ip TEXT,
  device TEXT, city TEXT, amount REAL, payee TEXT, score INT, action TEXT,
  reasons TEXT, status TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, event_id INT, ts REAL, status TEXT, hash TEXT);
CREATE TABLE IF NOT EXISTS frozen(user TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS reports(user TEXT, event_id INT UNIQUE, note TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS fails(key TEXT, ts REAL);
"""


def db_path():
    return os.environ.get("SENTINEL_DB") or str(Path(__file__).with_name("sentinel.db"))


def dev_secrets():
    """In local mode keys and passwords persist beside the database, so restarts keep working."""
    if os.environ.get("SENTINEL_DEV") != "1":
        return
    f = Path(db_path() + ".devkeys.json")
    if not f.exists():
        names = ["SECRET_KEY", "PASSWORD", "AUDIT_KEY"] + [
            "PASSWORD_" + u for u in ("ASHA", "RAVI", "MEENA", "JOHN", "SARA")]
        values = {"SENTINEL_" + n: secrets.token_urlsafe(12) for n in names}
        values["SENTINEL_MFA_KEY"] = Fernet.generate_key().decode()
        with os.fdopen(os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
            json.dump(values, out, indent=1)
        print("Local passwords written to", f, flush=True)
    for name, value in json.loads(f.read_text()).items():
        os.environ.setdefault(name, value)


def connect():
    path = db_path()
    db = sqlite3.connect(path, check_same_thread=False, timeout=10)
    db.row_factory = sqlite3.Row
    db.executescript(BASE)
    security.migrate(db)
    return db


if __name__ == "__main__":
    connect()
    print("Database ready")

