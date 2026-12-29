# SecureBank Sentinel

For the new multi-bank incident workspace, see [Sentinel Global](GLOBAL-PLATFORM.md).
The original application below remains a separate single-bank simulation.
Detects account takeover on simulated banking data and holds risky transfers.

## Run locally (Python 3.10+)
    pip install -r requirements.txt
    SENTINEL_DEV=1 python app.py
On Windows PowerShell: `$env:SENTINEL_DEV="1"; python app.py`
Open http://127.0.0.1:5000. Local mode writes passwords and keys to `sentinel.db.devkeys.json` (keep it private).

## Deploy (Render, paid web service with a persistent disk)
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn --workers 1 --threads 4 --bind 0.0.0.0:$PORT app:app`
- Disk mount path: `/var/data`
- Environment variables:
  - `SENTINEL_SECRET_KEY`: long random value (`python -c "import secrets; print(secrets.token_hex(32))"`)
  - `SENTINEL_PASSWORD`: admin password
  - `SENTINEL_PASSWORD_ASHA`, `_RAVI`, `_MEENA`, `_JOHN`, `_SARA` (full names, e.g. `SENTINEL_PASSWORD_RAVI`)
  - `SENTINEL_DB=/var/data/sentinel.db`
  - `SENTINEL_PROXY=1`
- Do not set `SENTINEL_DEV` in production. Keep one worker and one instance.

## Stage 1: staff security
- Production requires `SENTINEL_AUDIT_KEY`, `SENTINEL_ADMIN_TOTP` (base32) and `SENTINEL_MFA_KEY` (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`). Keep them in the host's secret store, never beside database backups.
- Key rotation: set `SENTINEL_MFA_KEY=new,old`, re-create staff, then drop the old key.
- Staff: `python manage.py create priya soc_analyst` (also `role`, `disable`). Re-create accounts made before encryption was added.
- Anchoring: schedule `python manage.py anchor` from a separate machine or send its output to write-once storage; check with `python manage.py verify anchor.json`. Entries newer than the last anchor are not protected against deletion.
- PostgreSQL plan: `postgres/README.md`.
- Tests: `python test_app.py`
- Not done: PostgreSQL in the app, Redis, KMS/HSM keys, encryption of other data at rest, backups, automated anchoring. Not bank-ready or independently reviewed.

The simulator, reset and tamper buttons are disabled in production unless `SENTINEL_DEMO=1`. Never set it with real data.

## Demo
1. Send normal traffic. 2. Launch account takeover. 3. Launch password spraying.
4. Show who was targeted, how, and the money stopped. 5. Download the report.

## Limits
All data is simulated. Never enter real banking details. Device and city are chosen by the demo checkbox.
Records are kept in SQLite across restarts. The hash chain catches edits, not removal of the newest records.

## Future scope
- Customer confirmation on a separate trusted device, and passkeys
- Real IP geolocation and device fingerprinting
- Phishing, banking-malware and mule-account detection
- Network map of accounts, devices and IPs
- Multiple admin roles with second-factor sign-in
- PostgreSQL and event streaming for high volume, HTTPS
- Security audit and compliance with RBI rules and India's data protection law

