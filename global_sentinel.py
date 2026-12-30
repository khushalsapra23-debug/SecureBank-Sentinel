"""Multi-bank incident service. All response actions are simulations."""
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid

from flask import Flask, g, jsonify, request, render_template
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import (Boolean, Column, Float, ForeignKey, ForeignKeyConstraint, Integer, Index,
                        MetaData, String, Table, Text, create_engine, select, insert, update, text, event)
from sqlalchemy.engine import make_url
from werkzeug.middleware.proxy_fix import ProxyFix
from global_detection import assess, EXTENDED_SIGNALS, POLICY_VERSION, explain

meta = MetaData()
versions = Table("gb_schema_version", meta, Column("version", Integer, primary_key=True))
banks = Table("gb_banks", meta, Column("id", String(64), primary_key=True))
credentials = Table("gb_credentials", meta, Column("digest", String(64), primary_key=True),
    Column("bank", String(64), ForeignKey("gb_banks.id"), nullable=False),
    Column("subject", String(64), nullable=False), Column("role", String(20), nullable=False),
    Column("active", Boolean, nullable=False), Column("expires", Float, nullable=False))
incidents = Table("gb_incidents", meta, Column("bank", String(64), primary_key=True),
    Column("id", String(32), primary_key=True), Column("level", Integer, nullable=False),
    Column("created", Float, nullable=False), Column("updated", Float, nullable=False),
    Column("status", String(20), nullable=False))
events = Table("gb_events", meta, Column("bank", String(64), primary_key=True),
    Column("id", String(32), primary_key=True), Column("incident", String(32), nullable=False),
    Column("account", String(64), nullable=False), Column("service", String(64), nullable=False),
    Column("channel", String(20), nullable=False), Column("signal", String(32), nullable=False),
    Column("indicator", String(64)), Column("occurred", Float, nullable=False),
    ForeignKeyConstraint(["bank","incident"], ["gb_incidents.bank","gb_incidents.id"]))
proposals = Table("gb_proposals", meta, Column("bank", String(64), primary_key=True),
    Column("id", String(32), primary_key=True), Column("incident", String(32), nullable=False),
    Column("action", String(32), nullable=False), Column("proposer", String(64), nullable=False),
    Column("approver", String(64)), Column("status", String(20), nullable=False),
    Column("created", Float, nullable=False),
    ForeignKeyConstraint(["bank","incident"], ["gb_incidents.bank","gb_incidents.id"]))
audit = Table("gb_audit", meta, Column("bank", String(64), primary_key=True),
    Column("id", String(32), primary_key=True), Column("actor", String(64), nullable=False),
    Column("action", String(40), nullable=False), Column("target", String(64), nullable=False),
    Column("created", Float, nullable=False), Column("role", String(20)), Column("outcome", String(20)))
receipts = Table("gb_receipts", meta, Column("bank", String(64), primary_key=True),
    Column("subject", String(64), primary_key=True), Column("nonce", String(64), primary_key=True),
    Column("body_hash", String(64), nullable=False), Column("result", Text, nullable=False),
    Column("created", Float, nullable=False))
recovery = Table("gb_recovery", meta, Column("bank", String(64), primary_key=True),
    Column("id", String(32), primary_key=True), Column("incident", String(32), nullable=False),
    Column("checks", Text, nullable=False), Column("author", String(64), nullable=False),
    Column("reviewer", String(64)), Column("status", String(20), nullable=False),
    Column("created", Float, nullable=False), Column("incident_updated", Float, nullable=False),
    ForeignKeyConstraint(["bank","incident"], ["gb_incidents.bank","gb_incidents.id"]))
intelligence = Table("gb_intelligence", meta, Column("bank", String(64), primary_key=True),
    Column("indicator", String(64), primary_key=True), Column("provider", String(64), primary_key=True),
    Column("confidence", String(12), nullable=False), Column("expires", Float, nullable=False))
notifications = Table("gb_notifications", meta, Column("bank", String(64), primary_key=True),
    Column("id", String(32), primary_key=True), Column("incident", String(32), nullable=False),
    Column("level", Integer, nullable=False), Column("created", Float, nullable=False),
    Column("acknowledged_by", String(64)),
    ForeignKeyConstraint(["bank","incident"], ["gb_incidents.bank","gb_incidents.id"]))
SCOPED = (incidents, events, proposals, audit, receipts, recovery, intelligence, notifications)
LOOKUP_INDEXES = (
    Index("ix_gb_event_window", events.c.bank, events.c.occurred),
    Index("ix_gb_event_incident", events.c.bank, events.c.incident, events.c.occurred),
    Index("ix_gb_event_indicator", events.c.bank, events.c.indicator, events.c.occurred),
    Index("ix_gb_event_service", events.c.bank, events.c.service, events.c.occurred),
    Index("ix_gb_audit_time", audit.c.bank, audit.c.created),
)
ROLES = {"sensor":{"ingest"}, "analyst":{"read","propose"}, "approver":{"read","approve"},
         "responder":{"read","simulate","ack"}, "auditor":{"read","audit"}, "intel":{"intelligence"}}
SIGNALS = {"failed_auth","new_device","payment_velocity","new_beneficiary","service_error",
           "traffic_spike","integrity_alert","session_anomaly","malware_signal"} | EXTENDED_SIGNALS
INFRA = {"service_error","traffic_spike","integrity_alert","mass_file_change","backup_failure",
         "api_error_spike","cloud_config_change","package_anomaly"}
CHANNELS = {"UPI","CARD","WIRE","API","IDENTITY","CLOUD","CORE","ENDPOINT","NETWORK"}
ACTIONS = {1:{"review_account","step_up_auth"}, 2:{"review_account","review_payment_path"},
           3:{"review_service","activate_emergency_review"}}
WINDOW = 900


def uid():
    return uuid.uuid4().hex


def valid_ref(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value))


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def private_host(url):
    """Railway private networking is already encrypted and its databases offer no verifiable TLS."""
    return (make_url(url).host or "").endswith(".railway.internal")


def scoped(table):
    return select(table).where(table.c.bank == g.bank)


OUTCOMES = {"event.ingest":"recorded", "intelligence.publish":"recorded", "response.propose":"pending",
            "response.approve":"approved", "response.reject":"rejected", "response.simulate":"simulated",
            "response.rollback":"rolled_back", "response.cancel":"cancelled", "incident.close":"closed",
            "recovery.record":"pending", "recovery.verify":"verified", "recovery.stale":"stale",
            "notification.ack":"acknowledged", "report.export":"exported"}


def log(action, target):
    g.conn.execute(insert(audit).values(bank=g.bank, id=uid(), actor=g.subject, role=g.role,
                   action=action, target=target, outcome=OUTCOMES[action], created=time.time()))


def one(table, id):
    return g.conn.execute(scoped(table).where(table.c.id == id)).mappings().first()


def create_app(config=None):
    dev = os.getenv("SENTINEL_GLOBAL_DEV") == "1"
    app = Flask(__name__, template_folder="global_templates", static_folder="global_static",
                static_url_path="/global-static")
    app.config.update(DATABASE_URL=os.getenv("GLOBAL_DATABASE_URL") or ("sqlite:///global-dev.db" if dev else None),
                      REDIS_URL=os.getenv("GLOBAL_REDIS_URL") or ("memory://" if dev else None),
                      MAX_CONTENT_LENGTH=8192, DEV=dev)
    if config:
        app.config.update(config)
    url = app.config["DATABASE_URL"]
    if not url or not app.config["REDIS_URL"]:
        raise RuntimeError("Configure GLOBAL_DATABASE_URL and GLOBAL_REDIS_URL, or explicitly enable local development")
    redis_url = app.config["REDIS_URL"]
    if not dev and (not url.startswith("postgresql+psycopg://")
                    or not (make_url(url).query.get("sslmode") == "verify-full" or private_host(url))
                    or not (redis_url.startswith("rediss://")
                            or (redis_url.startswith("redis://") and private_host(redis_url)))):
        raise RuntimeError("Non-development mode requires PostgreSQL with sslmode=verify-full and TLS Redis, "
                           "or Railway private network addresses")
    if os.getenv("GLOBAL_TRUST_PROXY") == "1":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    engine = create_engine(url, pool_pre_ping=True, hide_parameters=True)
    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _):
            connection.execute("PRAGMA foreign_keys=ON")
    app.extensions["global_engine"] = engine
    limiter = Limiter(key_func=get_remote_address, storage_uri=app.config["REDIS_URL"],
                      default_limits=["120 per minute"], swallow_errors=False)
    limiter.init_app(app)

    def check_runtime():
        if engine.dialect.name == "postgresql" and not app.config["DEV"]:
            with engine.connect() as conn:
                row = conn.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user")).one()
                if row[0] or row[1]:
                    raise RuntimeError("Runtime role must not bypass row security")
                rows = conn.execute(text("""SELECT c.relname,c.relrowsecurity,c.relforcerowsecurity,
                    pg_has_role(current_user,c.relowner,'MEMBER') FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                    WHERE n.nspname=current_schema() AND c.relname IN
                    ('gb_incidents','gb_events','gb_proposals','gb_audit','gb_receipts','gb_recovery','gb_intelligence','gb_notifications')""")).all()
                if len(rows) != len(SCOPED) or any(not r[1] or not r[2] or r[3] for r in rows):
                    raise RuntimeError("Initialize forced RLS with a separate schema owner")
                policies = conn.execute(text("""SELECT count(*) FROM pg_policies WHERE schemaname=current_schema()
                    AND policyname='tenant_scope' AND tablename IN
                    ('gb_incidents','gb_events','gb_proposals','gb_audit','gb_receipts','gb_recovery','gb_intelligence','gb_notifications')""")).scalar_one()
                mutable_audit = conn.execute(text("""SELECT has_table_privilege(current_user,'gb_audit','UPDATE')
                    OR has_table_privilege(current_user,'gb_audit','DELETE')
                    OR has_table_privilege(current_user,'gb_audit','TRUNCATE')""")).scalar_one()
                if policies != len(SCOPED) or mutable_audit:
                    raise RuntimeError("Runtime policies or audit permissions are unsafe")
                if conn.execute(select(versions.c.version)).scalar_one_or_none() != 2:
                    raise RuntimeError("Unsupported schema version")
    # Run checks on each request so a changed role or missing policy cannot silently go unnoticed.
    @app.before_request
    def authenticate():
        if not dev and not request.is_secure and request.path not in ("/health/live", "/health/ready"):
            return jsonify(error="HTTPS required"), 400
        if request.path == "/" or request.path.startswith("/global-static/") or request.path in ("/health/live", "/health/ready"):
            return
        check_runtime()
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not 32 <= len(token) <= 128:
            return jsonify(error="Bearer credential required"), 401
        with engine.connect() as conn:
            principal = conn.execute(select(credentials).where(credentials.c.digest == digest(token),
                              credentials.c.active.is_(True), credentials.c.expires > time.time())).mappings().first()
        if not principal or principal["role"] not in ROLES:
            return jsonify(error="Invalid credential"), 401
        g.bank, g.subject, g.role = principal["bank"], principal["subject"], principal["role"]
        g.conn = engine.connect()
        g.tx = g.conn.begin()
        if engine.dialect.name == "postgresql":
            g.conn.execute(text("SELECT set_config('app.tenant_id', :bank, true)"), {"bank":g.bank})
            if request.method == "POST":
                g.conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:bank, 0))"), {"bank":g.bank})
        elif request.method == "POST":
            g.conn.exec_driver_sql("BEGIN IMMEDIATE")

    @app.after_request
    def finish(response):
        if hasattr(g, "tx") and g.tx.is_active:
            if response.status_code < 400:
                g.tx.commit()
            else:
                g.tx.rollback()
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"
        if not dev:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.teardown_request
    def close(error):
        if hasattr(g, "conn"):
            if g.tx.is_active:
                g.tx.rollback()
            g.conn.close()

    def permit(permission):
        from functools import wraps
        def decorator(fn):
            @wraps(fn)
            def wrapped(*args, **kwargs):
                if permission not in ROLES[g.role]:
                    return jsonify(error="Forbidden"), 403
                return fn(*args, **kwargs)
            return wrapped
        return decorator

    @app.get("/")
    def home():
        return render_template("global.html")

    @app.get("/health/live")
    @limiter.exempt
    def live():
        return jsonify(status="ok")

    @app.get("/health/ready")
    @limiter.exempt
    def ready():
        """Report dependency readiness without exposing connection details."""
        try:
            check_runtime()
            with engine.connect() as conn:
                if conn.execute(select(versions.c.version)).scalar_one_or_none() != 2:
                    return jsonify(status="unavailable"), 503
            if app.config["REDIS_URL"] != "memory://":
                from redis import Redis
                client = Redis.from_url(app.config["REDIS_URL"], socket_connect_timeout=2, socket_timeout=2)
                try:
                    client.ping()
                finally:
                    client.close()
        except Exception:
            return jsonify(status="unavailable"), 503
        return jsonify(status="ready")

    @app.get("/api/whoami")
    def whoami():
        return jsonify(bank=g.bank, subject=g.subject, role=g.role, mode="simulation")

    @app.post("/api/events")
    @permit("ingest")
    def ingest():
        if not dev and request.path == "/api/events":
            return jsonify(error="Use the signed telemetry endpoint"), 403
        b = request.get_json(silent=True)
        if (not isinstance(b, dict) or set(b) - {"account","service","channel","signal","indicator"}
            or not valid_ref(b.get("account")) or not valid_ref(b.get("service"))
            or not isinstance(b.get("channel"), str) or b["channel"] not in CHANNELS
            or not isinstance(b.get("signal"), str) or b["signal"] not in SIGNALS
            or (b.get("indicator") is not None and not valid_ref(b["indicator"]))):
            return jsonify(error="Invalid normalized event"), 400
        stamp = time.time()
        match = []
        if b.get("indicator"):
            match.append(events.c.indicator == b["indicator"])
        if b["signal"] in INFRA:
            from sqlalchemy import and_
            match.append(and_(events.c.service == b["service"], events.c.signal.in_(INFRA)))
        from sqlalchemy import or_
        prior = None
        if match:
            prior = g.conn.execute(scoped(events).where(events.c.occurred >= stamp-WINDOW,
                or_(*match)).order_by(events.c.occurred.desc()).limit(1)).mappings().first()
        incident = prior["incident"] if prior else uid()
        if prior:
            current = g.conn.execute(scoped(incidents).where(incidents.c.id == incident)).mappings().first()
            if current["status"] != "open":
                prior = None
                incident = uid()
        if not prior:
            g.conn.execute(insert(incidents).values(bank=g.bank,id=incident,level=1,created=stamp,updated=stamp,status="open"))
        event_id = uid()
        g.conn.execute(insert(events).values(bank=g.bank,id=event_id,incident=incident,account=b["account"],
            service=b["service"],channel=b["channel"],signal=b["signal"],indicator=b.get("indicator"),occurred=stamp))
        evidence = g.conn.execute(scoped(events).where(events.c.incident == incident,
                                 events.c.occurred >= stamp-WINDOW)).mappings().all()
        accounts = {e["account"] for e in evidence}
        infra_events = [e for e in evidence if e["signal"] in INFRA and e["service"] == b["service"]]
        infra = {e["signal"] for e in infra_events}
        infra_accounts = {e["account"] for e in infra_events}
        level = 3 if len(infra_accounts) >= 3 and len(infra) >= 2 else 2 if len(accounts) >= 2 else 1
        # Escalation is monotonic while the incident remains open.
        if prior:
            level = max(level, current["level"])
        g.conn.execute(update(incidents).where(incidents.c.bank == g.bank, incidents.c.id == incident)
                       .values(level=level, updated=stamp))
        if level >= 2 and (not prior or level > current["level"]):
            g.conn.execute(insert(notifications).values(bank=g.bank,id=uid(),incident=incident,
                           level=level,created=stamp))
        log("event.ingest", event_id)
        return jsonify(event=event_id, incident=incident, level=level), 201

    @app.post("/api/telemetry")
    @permit("ingest")
    def telemetry():
        """Signed, replay-safe ingestion. The validated bearer token is the HMAC key."""
        stamp = request.headers.get("X-Sentinel-Timestamp", "")
        nonce = request.headers.get("Idempotency-Key", "")
        signature = request.headers.get("X-Sentinel-Signature", "")
        if not re.fullmatch(r"[0-9]{10}", stamp) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", nonce):
            return jsonify(error="Invalid signed request headers"), 400
        if abs(time.time() - int(stamp)) > 300:
            return jsonify(error="Request timestamp outside accepted window"), 401
        body_hash = hashlib.sha256(request.get_data(cache=True)).hexdigest()
        token = request.headers["Authorization"][7:]
        expected = hmac.new(token.encode(), f"{stamp}.{nonce}.{body_hash}".encode(), hashlib.sha256).hexdigest()
        if not re.fullmatch(r"[0-9a-f]{64}", signature) or not hmac.compare_digest(expected, signature):
            return jsonify(error="Invalid request signature"), 401
        old = g.conn.execute(scoped(receipts).where(receipts.c.subject == g.subject,
                             receipts.c.nonce == nonce)).mappings().first()
        if old:
            if old["body_hash"] != body_hash:
                return jsonify(error="Idempotency key reused with different payload"), 409
            return jsonify(json.loads(old["result"])), 201
        response, status = ingest()
        if status == 201:
            g.conn.execute(insert(receipts).values(bank=g.bank, subject=g.subject, nonce=nonce,
                body_hash=body_hash, result=json.dumps(response.get_json()), created=time.time()))
        return response, status

    @app.get("/api/incidents")
    @permit("read")
    def list_incidents():
        rows = g.conn.execute(scoped(incidents).order_by(incidents.c.updated.desc()).limit(100)).mappings().all()
        return jsonify(incidents=[dict(r) for r in rows])

    @app.get("/api/overview")
    @permit("read")
    def overview():
        from sqlalchemy import func
        since = time.time() - 86400
        window = (events.c.bank == g.bank, events.c.occurred >= since)
        total, accounts = g.conn.execute(select(func.count(), func.count(events.c.account.distinct()))
                                         .select_from(events).where(*window)).one()
        def breakdown(column):
            rows = g.conn.execute(select(column, func.count().label("count")).where(*window)
                                  .group_by(column).order_by(func.count().desc(), column).limit(12)).all()
            return [{"name": name, "count": count} for name, count in rows]
        channels = breakdown(events.c.channel)
        return jsonify(window_hours=24, events=total, accounts=accounts, channels=channels,
                       upi_events=next((r["count"] for r in channels if r["name"] == "UPI"), 0),
                       signals=breakdown(events.c.signal), services=breakdown(events.c.service))

    @app.get("/api/incidents/<id>")
    @permit("read")
    def detail(id):
        item = one(incidents, id)
        if not item:
            return jsonify(error="Not found"), 404
        evidence = g.conn.execute(scoped(events).where(events.c.incident == id)
                                 .order_by(events.c.occurred.desc()).limit(500)).mappings().all()
        evidence = list(reversed(evidence))
        plans = g.conn.execute(scoped(proposals).where(proposals.c.incident == id)).mappings().all()
        recent = g.conn.execute(select(events.c.service, events.c.signal, events.c.indicator)
            .where(events.c.bank == g.bank, events.c.incident == id, events.c.occurred >= time.time()-WINDOW)
            .distinct()).mappings().all()
        recovery_rows = g.conn.execute(scoped(recovery).where(recovery.c.incident == id)).mappings().all()
        indicators = {r["indicator"] for r in recent if r["indicator"]}
        matches = g.conn.execute(scoped(intelligence).where(intelligence.c.indicator.in_(indicators),
                                intelligence.c.expires > time.time())).mappings().all() if indicators else []
        return jsonify(incident=dict(item), evidence=[dict(r) for r in evidence], proposals=[dict(r) for r in plans],
                       assessments=explain(assess(recent)), policy_version=POLICY_VERSION,
                       recovery=[dict(r) for r in recovery_rows], intelligence=[dict(r) for r in matches],
                       allowed_actions=sorted(ACTIONS[item["level"]]))

    @app.post("/api/intelligence")
    @permit("intelligence")
    def publish_intelligence():
        body = request.get_json(silent=True)
        if (not isinstance(body, dict) or set(body) != {"indicator","confidence","expires"}
            or not valid_ref(body.get("indicator")) or not isinstance(body.get("confidence"), str)
            or body["confidence"] not in ("low","medium","high")
            or type(body.get("expires")) not in (int, float)
            or not time.time() < body["expires"] <= time.time() + 30*86400):
            return jsonify(error="Invalid intelligence record or expiry"), 400
        key = (intelligence.c.bank == g.bank, intelligence.c.indicator == body["indicator"],
               intelligence.c.provider == g.subject)
        exists = g.conn.execute(select(intelligence).where(*key)).first()
        if exists:
            g.conn.execute(update(intelligence).where(*key).values(confidence=body["confidence"],expires=body["expires"]))
        else:
            g.conn.execute(insert(intelligence).values(bank=g.bank, indicator=body["indicator"],provider=g.subject,
                           confidence=body["confidence"],expires=body["expires"]))
        log("intelligence.publish", body["indicator"])
        return jsonify(status="recorded"), 201

    @app.post("/api/incidents/<id>/proposals")
    @permit("propose")
    def propose(id):
        item = one(incidents, id)
        b = request.get_json(silent=True)
        if not item:
            return jsonify(error="Not found"), 404
        if item["status"] != "open":
            return jsonify(error="Incident is closed"), 409
        if not isinstance(b, dict) or not isinstance(b.get("action"), str) or b["action"] not in ACTIONS[item["level"]]:
            return jsonify(error="Action not allowed for incident level"), 400
        if g.conn.execute(scoped(proposals).where(proposals.c.incident == id, proposals.c.action == b["action"],
                          proposals.c.status.in_(["pending","approved","simulated"]))).first():
            return jsonify(error="This action already has an open proposal"), 409
        p = uid()
        g.conn.execute(insert(proposals).values(bank=g.bank,id=p,incident=id,action=b["action"],
                       proposer=g.subject,status="pending",created=time.time()))
        log("response.propose", p)
        return jsonify(id=p,status="pending"), 201

    @app.post("/api/proposals/<id>/approve")
    @permit("approve")
    def approve(id):
        p = one(proposals, id)
        if not p:
            return jsonify(error="Not found"), 404
        if p["status"] != "pending" or p["proposer"] == g.subject:
            return jsonify(error="Independent approval required"), 409
        incident = one(incidents, p["incident"])
        if incident["status"] != "open" or p["action"] not in ACTIONS[incident["level"]]:
            return jsonify(error="Proposal no longer matches incident policy"), 409
        g.conn.execute(update(proposals).where(proposals.c.bank == g.bank, proposals.c.id == id)
                       .values(status="approved",approver=g.subject))
        log("response.approve", id)
        return jsonify(status="approved")

    @app.post("/api/proposals/<id>/reject")
    @permit("approve")
    def reject(id):
        p = one(proposals, id)
        if not p:
            return jsonify(error="Not found"), 404
        if p["status"] != "pending" or p["proposer"] == g.subject:
            return jsonify(error="Independent review of a pending proposal required"), 409
        # "approver" holds whoever decided the proposal; status says which way.
        g.conn.execute(update(proposals).where(proposals.c.bank == g.bank, proposals.c.id == id)
                       .values(status="rejected",approver=g.subject))
        log("response.reject", id)
        return jsonify(status="rejected")

    @app.get("/api/proposals/pending")
    @permit("approve")
    def pending_proposals():
        rows = g.conn.execute(scoped(proposals).where(proposals.c.status == "pending")
                              .order_by(proposals.c.created).limit(100)).mappings().all()
        return jsonify(proposals=[dict(r) for r in rows])

    @app.post("/api/proposals/<id>/simulate")
    @permit("simulate")
    def simulate(id):
        p = one(proposals, id)
        if not p:
            return jsonify(error="Not found"), 404
        if p["status"] != "approved" or not p["approver"]:
            return jsonify(error="Approval required"), 409
        incident = one(incidents, p["incident"])
        if incident["status"] != "open" or p["action"] not in ACTIONS[incident["level"]]:
            return jsonify(error="Proposal no longer matches incident policy"), 409
        g.conn.execute(update(proposals).where(proposals.c.bank == g.bank, proposals.c.id == id)
                       .values(status="simulated"))
        log("response.simulate", id)
        return jsonify(status="simulated", bank_action=False)

    @app.post("/api/proposals/<id>/rollback")
    @permit("simulate")
    def rollback(id):
        p = one(proposals, id)
        if not p:
            return jsonify(error="Not found"), 404
        if p["status"] != "simulated":
            return jsonify(error="Only simulated responses can be rolled back"), 409
        g.conn.execute(update(proposals).where(proposals.c.bank == g.bank, proposals.c.id == id)
                       .values(status="rolled_back"))
        log("response.rollback", id)
        return jsonify(status="rolled_back", bank_action=False)

    @app.post("/api/proposals/<id>/cancel")
    @permit("approve")
    def cancel(id):
        p = one(proposals, id)
        if not p:
            return jsonify(error="Not found"), 404
        if p["status"] not in ("pending", "approved"):
            return jsonify(error="Proposal cannot be cancelled"), 409
        g.conn.execute(update(proposals).where(proposals.c.bank == g.bank, proposals.c.id == id)
                       .values(status="cancelled"))
        log("response.cancel", id)
        return jsonify(status="cancelled")

    @app.post("/api/incidents/<id>/close")
    @permit("approve")
    def close_incident(id):
        item = one(incidents, id)
        if not item:
            return jsonify(error="Not found"), 404
        if item["status"] != "open":
            return jsonify(error="Incident is already closed"), 409
        pending = g.conn.execute(scoped(proposals).where(proposals.c.incident == id,
            proposals.c.status.in_(["pending","approved","simulated"]))).first()
        if pending:
            return jsonify(error="Resolve response proposals before closing"), 409
        if item["level"] == 3:
            verified = g.conn.execute(scoped(recovery).where(recovery.c.incident == id,
                recovery.c.status == "verified", recovery.c.incident_updated == item["updated"])).first()
            if not verified:
                return jsonify(error="Level 3 recovery verification required"), 409
        g.conn.execute(update(incidents).where(incidents.c.bank == g.bank, incidents.c.id == id)
                       .values(status="closed", updated=time.time()))
        log("incident.close", id)
        return jsonify(status="closed")

    @app.post("/api/incidents/<id>/recovery")
    @permit("propose")
    def record_recovery(id):
        item = one(incidents, id)
        body = request.get_json(silent=True)
        required = {"backup_check", "service_validation", "monitoring_check"}
        if not item:
            return jsonify(error="Not found"), 404
        if item["status"] != "open":
            return jsonify(error="Incident is closed"), 409
        if not isinstance(body, dict) or set(body) != required or not all(valid_ref(v) for v in body.values()):
            return jsonify(error="Provide pseudonymous evidence references for all recovery checks"), 400
        stale = g.conn.execute(scoped(recovery).where(recovery.c.incident == id,
            recovery.c.incident_updated != item["updated"], recovery.c.status.in_(["pending","verified"]))).mappings().all()
        for previous in stale:
            g.conn.execute(update(recovery).where(recovery.c.bank == g.bank, recovery.c.id == previous["id"])
                           .values(status="stale"))
            log("recovery.stale", previous["id"])
        existing = g.conn.execute(scoped(recovery).where(recovery.c.incident == id,
            recovery.c.status.in_(["pending", "verified"]))).first()
        if existing:
            return jsonify(error="Recovery record already exists"), 409
        rid = uid()
        g.conn.execute(insert(recovery).values(bank=g.bank,id=rid,incident=id,checks=json.dumps(body),
                       author=g.subject,status="pending",created=time.time(),incident_updated=item["updated"]))
        log("recovery.record", rid)
        return jsonify(id=rid,status="pending"), 201

    @app.post("/api/recovery/<id>/verify")
    @permit("approve")
    def verify_recovery(id):
        record = one(recovery, id)
        if not record:
            return jsonify(error="Not found"), 404
        if record["status"] != "pending" or record["author"] == g.subject:
            return jsonify(error="Independent recovery review required"), 409
        incident = one(incidents, record["incident"])
        if incident["status"] != "open" or incident["updated"] != record["incident_updated"]:
            return jsonify(error="Incident changed; submit updated recovery evidence"), 409
        g.conn.execute(update(recovery).where(recovery.c.bank == g.bank, recovery.c.id == id)
                       .values(status="verified",reviewer=g.subject))
        log("recovery.verify", id)
        return jsonify(status="verified")

    @app.get("/api/incidents/<id>/timeline")
    @permit("read")
    def timeline(id):
        from sqlalchemy import literal, union_all
        if not one(incidents, id):
            return jsonify(error="Not found"), 404
        targets = union_all(select(literal(id)), *(select(t.c.id).where(t.c.bank == g.bank,
                            t.c.incident == id) for t in (events, proposals, recovery, notifications)))
        rows = g.conn.execute(scoped(audit).where(audit.c.target.in_(targets))
                               .order_by(audit.c.created.desc()).limit(500)).mappings().all()
        return jsonify(timeline=[dict(r) for r in rows], limit=500)

    @app.get("/api/incidents/<id>/report")
    @permit("audit")
    def report(id):
        item = one(incidents, id)
        if not item:
            return jsonify(error="Not found"), 404
        def rows(table):
            return g.conn.execute(scoped(table).where(table.c.incident == id)).mappings().all()
        def when(t):
            return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))
        evidence = sorted(rows(events), key=lambda e: e["occurred"])
        log("report.export", id)
        targets = {id} | {r["id"] for t in (events, proposals, recovery, notifications) for r in rows(t)}
        history = g.conn.execute(scoped(audit).where(audit.c.target.in_(targets))
                                 .order_by(audit.c.created)).mappings().all()
        matches = explain(assess([e for e in evidence if e["occurred"] >= item["updated"] - WINDOW]))
        out = ["SECUREBANK SENTINEL - INCIDENT REPORT (SIMULATION ONLY)",
               f"Bank: {g.bank}", f"Incident: {id}", f"Level: {item['level']}   Status: {item['status']}",
               "", "ASSESSMENT (latest 15 minute window)"]
        out += [f"- {m['category']}: {m['happened']}. {m['why']}. Recommended: {m['next']}." for m in matches] or ["- No rule matched"]
        out += ["", "EVIDENCE"] + [f"- {when(e['occurred'])} {e['signal']} account={e['account']} service={e['service']}" for e in evidence]
        out += ["", "APPROVALS AND RESPONSE"] + ([f"- {p['action']}: {p['status']}, proposed by {p['proposer']}, {'rejected' if p['status'] == 'rejected' else 'approved'} by {p['approver'] or '-'}" for p in rows(proposals)] or ["- None"])
        out += ["", "RECOVERY"] + ([f"- {r['status']}: author {r['author']}, reviewer {r['reviewer'] or '-'}" for r in rows(recovery)] or ["- None"])
        out += ["", "AUDIT HISTORY"] + [f"- {when(a['created'])} {a['action']} by {a['actor']} ({a['role'] or '-'}): {a['outcome'] or '-'}" for a in history]
        return app.response_class("\n".join(out) + "\n", mimetype="text/plain",
                                  headers={"Content-Disposition": f"attachment; filename=incident-{id[:12]}.txt"})

    @app.get("/api/audit")
    @permit("audit")
    def audit_list():
        rows = g.conn.execute(scoped(audit).order_by(audit.c.created.desc()).limit(100)).mappings().all()
        return jsonify(audit=[dict(r) for r in rows])

    @app.get("/api/notifications")
    @permit("read")
    def notification_list():
        rows = g.conn.execute(scoped(notifications).order_by(notifications.c.created.desc()).limit(100)).mappings().all()
        return jsonify(notifications=[dict(r) for r in rows])

    @app.post("/api/notifications/<id>/ack")
    @permit("ack")
    def acknowledge(id):
        item = one(notifications, id)
        if not item:
            return jsonify(error="Not found"), 404
        if not item["acknowledged_by"]:
            g.conn.execute(update(notifications).where(notifications.c.bank == g.bank, notifications.c.id == id)
                           .values(acknowledged_by=g.subject))
            log("notification.ack", id)
        return jsonify(status="acknowledged")

    @app.cli.command("init-db")
    def init_db():
        """Initialize or upgrade using a separate schema-owner identity."""
        from sqlalchemy import inspect
        existing = set(inspect(engine).get_table_names()) & {t.name for t in meta.tables.values()}
        version = None
        if existing:
            with engine.connect() as conn:
                if "gb_schema_version" not in existing:
                    raise RuntimeError("Unknown schema. Use an approved migration before continuing.")
                version = conn.execute(select(versions.c.version)).scalar_one_or_none()
                if version not in (1, 2):
                    raise RuntimeError("Unknown schema version. Use an approved migration.")
            # Additive and nullable, so the version stays 2 and the previous release keeps working.
            present = {c["name"] for c in inspect(engine).get_columns("gb_audit")}
            with engine.begin() as conn:
                for column in ("role", "outcome"):
                    if column not in present:
                        conn.exec_driver_sql(f"ALTER TABLE gb_audit ADD COLUMN {column} VARCHAR(20)")
            if version == 2:
                print("Schema version 2 already initialized.")
                return
        with engine.begin() as conn:
            if version == 1:
                receipts.create(conn, checkfirst=True)
                recovery.create(conn, checkfirst=True)
                intelligence.create(conn, checkfirst=True)
                notifications.create(conn, checkfirst=True)
            else:
                meta.create_all(conn)
            for index in LOOKUP_INDEXES:
                index.create(conn, checkfirst=True)
            if engine.dialect.name == "postgresql":
                for table in ((receipts, recovery, intelligence, notifications) if version == 1 else SCOPED):
                    name = table.name
                    conn.exec_driver_sql(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
                    conn.exec_driver_sql(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
                    conn.exec_driver_sql(f"DROP POLICY IF EXISTS tenant_scope ON {name}")
                    conn.exec_driver_sql(f"CREATE POLICY tenant_scope ON {name} USING "
                        "(bank = current_setting('app.tenant_id', true)) WITH CHECK "
                        "(bank = current_setting('app.tenant_id', true))")
            if version == 1:
                conn.execute(update(versions).where(versions.c.version == 1).values(version=2))
            else:
                conn.execute(insert(versions).values(version=2))
        print("Schema version 2 ready. Configure restricted runtime grants separately.")

    @app.cli.command("issue-token")
    def issue_token():
        """Provision a bank-scoped credential from a trusted operator terminal."""
        import click
        bank = click.prompt("Bank ID")
        subject = click.prompt("Subject ID")
        role = click.prompt("Role", type=click.Choice(list(ROLES)))
        if not valid_ref(bank) or not valid_ref(subject):
            raise click.ClickException("Invalid bank or subject ID")
        token = secrets.token_urlsafe(32)
        with engine.begin() as conn:
            if not conn.execute(select(banks.c.id).where(banks.c.id == bank)).first():
                conn.execute(insert(banks).values(id=bank))
            conn.execute(insert(credentials).values(digest=digest(token),bank=bank,subject=subject,role=role,
                                                     active=True,expires=time.time()+86400))
            if engine.dialect.name == "postgresql":
                conn.execute(text("SELECT set_config('app.tenant_id', :bank, true)"), {"bank":bank})
            conn.execute(insert(audit).values(bank=bank,id=uid(),actor="local-operator",
                                              action="credential.issue",target=subject,created=time.time()))
        click.echo("Store securely. Token shown once: " + token)

    @app.cli.command("revoke-token")
    def revoke_token():
        import click
        token = click.prompt("Credential to revoke", hide_input=True)
        with engine.begin() as conn:
            principal = conn.execute(select(credentials).where(credentials.c.digest == digest(token))).mappings().first()
            count = conn.execute(update(credentials).where(credentials.c.digest == digest(token))
                                 .values(active=False)).rowcount
            if principal:
                if engine.dialect.name == "postgresql":
                    conn.execute(text("SELECT set_config('app.tenant_id', :bank, true)"), {"bank":principal["bank"]})
                conn.execute(insert(audit).values(bank=principal["bank"],id=uid(),actor="local-operator",
                    action="credential.revoke",target=principal["subject"],created=time.time()))
        click.echo("Revoked." if count else "Credential not found.")

    @app.cli.command("seed-demo")
    def seed_demo():
        """Create two isolated synthetic banks for local evaluation only."""
        import click
        if not app.config["DEV"]:
            raise click.ClickException("Development mode required")
        for bank in ("demo-bank-a", "demo-bank-b"):
            with engine.begin() as conn:
                if conn.execute(select(banks.c.id).where(banks.c.id == bank)).first():
                    raise click.ClickException("Demo bank already exists")
                conn.execute(insert(banks).values(id=bank))
                tokens = {}
                for role in ROLES:
                    token = secrets.token_urlsafe(32)
                    tokens[role] = token
                    conn.execute(insert(credentials).values(digest=digest(token), bank=bank,
                        subject=role, role=role, active=True,expires=time.time()+86400))
            with app.test_client() as client:
                for account in ("acct-101","acct-102","acct-103"):
                    for signal in ("service_error","traffic_spike"):
                        result = client.post("/api/events", headers={"Authorization":"Bearer " + tokens["sensor"]},
                            json={"account":account,"service":"payment-gateway","channel":"API",
                                  "signal":signal,"indicator":"sim-cluster"})
                        if result.status_code != 201:
                            raise click.ClickException("Synthetic event seeding failed")
                for signal in ("payment_velocity", "new_beneficiary"):
                    result = client.post("/api/events", headers={"Authorization":"Bearer " + tokens["sensor"]},
                        json={"account":"acct-101","service":"upi-gateway","channel":"UPI",
                              "signal":signal,"indicator":"sim-cluster"})
                    if result.status_code != 201:
                        raise click.ClickException("Synthetic UPI seeding failed")
            click.echo(bank + " analyst token: " + tokens["analyst"])
            click.echo(bank + " approver token: " + tokens["approver"])
            click.echo(bank + " responder token: " + tokens["responder"])
            click.echo(bank + " auditor token: " + tokens["auditor"])
            click.echo(bank + " sensor token: " + tokens["sensor"])

    return app

