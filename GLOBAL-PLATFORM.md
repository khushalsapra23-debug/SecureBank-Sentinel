# Sentinel Global

A separate multi-bank incident workspace built alongside the original Stage 1 application. It accepts normalized synthetic security signals and supports scoped investigation and simulated response. It does not connect to banks or execute containment.

## Local evaluation

On Windows, extract the complete project and double-click Start-Sentinel-Global.cmd.
Python 3.12 with the Windows py launcher and internet access for dependencies are required.
Keep the console open and use the analyst token printed on first startup.

Use Python 3.12 in a virtual environment. From the repository root in PowerShell

```
python -m pip install -r requirements-global-dev.txt
$env:SENTINEL_GLOBAL_DEV = "1"
python -m flask --app global_app init-db
python -m flask --app global_app seed-demo
python global_app.py
```

Open http://127.0.0.1:5001. The seed command prints separate short-lived tokens for two synthetic banks. Paste the analyst token into the workspace. Disconnect and connect with the approver and responder tokens to exercise the review workflow. The sensor token is for the ingestion API. Tokens expire after 24 hours. The seed command refuses to overwrite existing demo banks.

Development uses SQLite and memory rate limits. Keep the development server on loopback. Never enter real bank data or expose development mode.

## Capabilities

- Bank identity is derived from a hashed, expiring bearer credential. Requests cannot select a bank through the payload.
- Every incident, event, proposal and audit query is scoped to that bank. Composite foreign keys prevent cross-bank links. PostgreSQL adds forced row security with transaction-local tenant context.
- A 15-minute correlation window groups shared indicators and infrastructure signals. Level 1 covers an individual account. Level 2 requires multiple accounts. Level 3 requires at least three accounts and two distinct infrastructure signal types on the same service. These are initial deterministic rules for evaluation.
- Analysts propose predefined actions. A different subject with the approver role must approve. Responders can simulate and roll back the recorded response. Policy is checked again at approval and simulation time.
- Approvers can cancel stale proposals and close incidents after active responses are resolved. Audit records capture workflow changes.
- The UI shows data from the selected bank only. There is no cross-bank sharing or global customer identifier.

## API

Send Authorization with a Bearer credential. All identifiers must be pseudonymous, 1 to 64 letters, digits, underscores or hyphens.

- POST /api/telemetry requires a sensor credential and signed headers. Send account, service, channel, signal and optionally indicator. Channel and signal values are enumerated in global_sentinel.py. The unsigned /api/events route is development-only.
- GET /api/incidents and GET /api/incidents/{id} require read access.
- POST /api/incidents/{id}/proposals accepts an action from the incident's allowed_actions.
- POST /api/proposals/{id}/approve, /cancel, /simulate and /rollback require the corresponding roles.
- POST /api/incidents/{id}/close requires an approver.
- GET /api/audit requires an auditor.

All response actions change Sentinel records only. No bank account is frozen, no traffic is blocked and no payment is initiated.

## Detection and response evidence

GET /api/overview supplies the dashboard's bank-scoped 24-hour event counts, distinct observed accounts, UPI count and channel, signal and service breakdowns. Counts describe received telemetry, not all bank transactions. The breakdowns show up to 12 entries each.

The engine correlates normalized signals within a 15-minute window and evaluates the versioned rules in global_detection.py. Incident details show matching categories and their supporting signals. The rules include suspected account takeover, payment fraud, ransomware, DDoS, API abuse, insider risk, supply-chain risk, mobile risk, SIM changes and cloud risk. These are hypotheses based on supplied telemetry. There is no trained ML model, malware scanner, traffic inspection or guarantee of detection.

POST /api/intelligence accepts an indicator, confidence (low, medium or high) and an expires Unix timestamp up to 30 days in the future. It requires the intel role and is scoped to the credential's bank. Matching indicators enrich incident evidence. A bank must validate the source before publishing. No external feeds are connected.

GET /api/notifications lists the bank's recorded escalations. A responder can acknowledge one through POST /api/notifications/{id}/ack. Notifications are stored for polling and are not delivered to an external SOC. GET /api/incidents/{id}/timeline returns up to 500 recent matching audit entries. Use the audit endpoint for broader review.

An analyst can record recovery evidence via POST /api/incidents/{id}/recovery using pseudonymous backup_check, service_validation and monitoring_check references. A different approver verifies it through POST /api/recovery/{id}/verify. New incident activity makes prior evidence stale. Level 3 closure requires current verified evidence. These records attest to checks performed elsewhere and do not restore systems or validate backups themselves.

## Signed telemetry

Use TLS for all non-loopback traffic. The sensor sends Authorization with a Bearer token, X-Sentinel-Timestamp with Unix seconds, and Idempotency-Key with a unique 16–64 character identifier using letters, digits, underscores or hyphens. X-Sentinel-Signature is the lowercase hexadecimal HMAC-SHA256 of the UTF-8 string timestamp + "." + nonce + "." + SHA256(raw request body in hexadecimal), keyed by the bearer token. The accepted clock skew is five minutes. A retry with the same key and identical body returns the recorded result within the time window. Reusing the key with a different body is rejected. Keep tokens in a secret manager and synchronize clocks. This protocol does not replace TLS or workload identity.

## Deployment boundaries

The non-development configuration requires GLOBAL_DATABASE_URL using postgresql+psycopg with sslmode=verify-full and GLOBAL_REDIS_URL using rediss. Configure certificate trust for both services. Terminate HTTPS at a trusted ingress. GLOBAL_TRUST_PROXY=1 trusts one forwarded hop and is appropriate only when direct access is blocked and the proxy overwrites forwarded headers.

Initialize schema version 2 using a separate schema-owner identity. The init-db command upgrades version 1 to 2. Back up and verify restoration before upgrading. Do not use the schema owner or a superuser for the web process. Grant the runtime USAGE on its schema and SELECT on the tables. Grant INSERT on gb_events, gb_incidents, gb_proposals, gb_audit, gb_receipts, gb_recovery, gb_intelligence and gb_notifications. Grant UPDATE on gb_incidents, gb_proposals, gb_recovery, gb_intelligence and gb_notifications. Do not grant UPDATE, DELETE or TRUNCATE on gb_audit. Keep credential provisioning and schema modification in separate operator identities. The runtime needs read access to the credential registry for token verification.

Use the issue-token and revoke-token CLI commands only from a controlled operator environment. Bind subject IDs to independently verified identities. The CLI currently issues 24-hour bearer tokens and does not provide enterprise SSO or MFA. Replace it with bank-approved identity federation, short-lived workload credentials and verified human MFA before any real integration.

Production request handling checks PostgreSQL role privileges, forced row security, policy presence and audit permissions. Row security assumes trusted application code and does not protect against a compromised database owner or SQL that changes the tenant context. Use separate databases and keys where bank policy or jurisdiction requires stronger isolation.

## Global rollout requirements

Each bank needs an approved data contract, region and retention policy, lawful processing assessment, incident escalation contacts and a tested recovery plan. Use region-specific deployments when required. Integrate authorised SIEM, endpoint, identity, network and payment systems through separately reviewed adapters. Never ingest banking passwords, PINs or OTPs.

Before live use, add independent immutable audit export, tenant quotas, managed key rotation, high availability, backups and restoration drills, observability, threat-feed validation, adversarial testing and measured false-positive rates. Obtain bank approval and local regulatory review. The current action simulator provides no live enforcement. A future execution adapter needs bounded scope, independent authorization, idempotency, rollback and emergency stop controls.

## Verification

```
python -m pytest -q test_global.py test_global_postgres.py
```

The PostgreSQL integration test requires GLOBAL_TEST_POSTGRES_URL pointing to a disposable database named global_test with a role permitted to create test schemas and roles. It creates and removes a random schema and role. CI supplies an isolated PostgreSQL service. SQLite tests do not establish PostgreSQL isolation.

## References

- [NIST Cybersecurity Framework 2.0](https://www.nist.gov/cyberframework)
- [OWASP multi-tenant security guidance](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html)
- [PostgreSQL row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)

These references inform the design. No certification or regulatory compliance is claimed.

