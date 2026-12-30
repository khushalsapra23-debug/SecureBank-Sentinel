"""Local demo: one synthetic account takeover followed by suspicious payments."""
import os, secrets, time
from sqlalchemy import insert

os.environ["SENTINEL_GLOBAL_DEV"] = "1"
import global_sentinel as s

app = s.create_app()
if app.test_cli_runner().invoke(args=["init-db"]).exit_code:
    raise SystemExit("Database initialisation failed")
bank = "takeover-" + secrets.token_hex(3)
tokens = {role: secrets.token_urlsafe(32) for role in ("sensor", "analyst", "approver", "responder", "auditor")}
with app.extensions["global_engine"].begin() as conn:
    conn.execute(insert(s.banks).values(id=bank))
    for role, token in tokens.items():
        conn.execute(insert(s.credentials).values(digest=s.digest(token), bank=bank, subject=role,
                                                  role=role, active=True, expires=time.time() + 86400))
client = app.test_client()
for signal in ("failed_auth", "new_device", "session_anomaly", "new_beneficiary", "payment_velocity"):
    r = client.post("/api/events", headers={"Authorization": "Bearer " + tokens["sensor"]}, json={
        "account": "acct-demo", "service": "upi-gateway", "channel": "UPI", "signal": signal,
        "indicator": "demo-device"})
    assert r.status_code == 201, r.get_json()
print("Scenario ready in bank", bank)
for role in ("analyst", "approver", "responder", "auditor"):
    print(f"{role}: {tokens[role]}")
