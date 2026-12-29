"""Send synthetic events to an operator-approved HTTPS Sentinel deployment."""
import getpass
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    base = input("Sentinel HTTPS origin (e.g. https://name.onrender.com): ").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(base)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or
            parsed.password or parsed.path or parsed.query or parsed.fragment):
        raise SystemExit("Enter an HTTPS origin without credentials, path or query.")
    token = getpass.getpass("Sensor token: ").strip()
    if not 32 <= len(token) <= 128:
        raise SystemExit("Invalid token length.")
    opener = urllib.request.build_opener(NoRedirect())
    events = [
        {"account": account, "service": "demo-payment-api", "channel": "API",
         "signal": signal, "indicator": "demo-cluster"}
        for account in ("demo-acct-1", "demo-acct-2", "demo-acct-3")
        for signal in ("service_error", "traffic_spike")
    ]
    events.extend({"account": "demo-acct-1", "service": "demo-upi",
                   "channel": "UPI", "signal": signal, "indicator": "demo-cluster"}
                  for signal in ("payment_velocity", "new_beneficiary"))
    for event in events:
        body = json.dumps(event, separators=(",", ":")).encode()
        stamp, nonce = str(int(time.time())), secrets.token_urlsafe(24)
        digest = hashlib.sha256(body).hexdigest()
        signature = hmac.new(token.encode(), f"{stamp}.{nonce}.{digest}".encode(), hashlib.sha256).hexdigest()
        req = urllib.request.Request(base + "/api/telemetry", data=body, method="POST", headers={
            "Authorization": "Bearer " + token, "Content-Type": "application/json",
            "X-Sentinel-Timestamp": stamp, "Idempotency-Key": nonce,
            "X-Sentinel-Signature": signature,
        })
        try:
            with opener.open(req, timeout=15) as response:
                if response.status != 201:
                    raise SystemExit("Unexpected response.")
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"Request failed with HTTP {exc.code}; check the origin and sensor token.") from None
        except urllib.error.URLError:
            raise SystemExit("Connection failed; check the HTTPS origin.") from None
    print(f"Sent {len(events)} synthetic events.")


if __name__ == "__main__":
    main()
