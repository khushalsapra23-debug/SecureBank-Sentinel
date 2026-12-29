"""python manage.py create <user> <role> | role <user> <role> | disable <user> | anchor | verify <anchor.json>
Needs SENTINEL_AUDIT_KEY; create also needs SENTINEL_MFA_KEY."""
import base64, getpass, json, os, secrets, sys
from werkzeug.security import generate_password_hash
import security
from db import connect, dev_secrets


def main(cmd="", name="", role=""):
    dev_secrets()
    key = os.environ.get("SENTINEL_AUDIT_KEY") or sys.exit(__doc__)
    db = connect()
    if cmd == "anchor":
        return print(json.dumps(security.anchor(db, key)))
    if cmd == "verify":
        with open(name) as f:
            good = security.check_anchor(db, key, json.load(f))
        print("Audit log matches anchor" if good else "AUDIT LOG ALTERED OR TRUNCATED")
        sys.exit(0 if good else 1)
    if not security.verify(db, key):
        sys.exit("Audit key does not match this database, or the log was altered. Nothing changed.")
    if name in ("", "admin") or cmd not in ("create", "role", "disable") or (cmd != "disable" and role not in security.ROLES):
        sys.exit(__doc__ + f"\nRoles: {', '.join(security.ROLES)}. 'admin' is set by environment variables.")
    if cmd == "create":
        password = getpass.getpass("Password (12+ characters): ")
        if len(password) < 12:
            sys.exit("Too short")
        totp = base64.b32encode(secrets.token_bytes(20)).decode()
        db.execute("INSERT INTO staff(username,role,pw,totp) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE "
                   "SET role=excluded.role, pw=excluded.pw, totp=excluded.totp, active=1, ver=ver+1",
                   (name, role, generate_password_hash(password), security.encrypt(totp)))
        print("Authenticator key (shown once):", totp)
    else:
        sql, args = (("role=?", (role, name)) if cmd == "role" else ("active=0", (name,)))
        if not db.execute(f"UPDATE staff SET {sql}, ver=ver+1 WHERE username=?", args).rowcount:
            sys.exit("No such account")
    security.record(db, key, "cli:" + getpass.getuser(), f"staff {cmd} {name} {role}".strip(), "local", 200)


if __name__ == "__main__":
    main(*sys.argv[1:4])

