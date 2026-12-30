"""Versioned, explainable detection rules for normalized telemetry."""

POLICY_VERSION = "1.0"

# Each rule requires all listed signals on the same service in the active window.
RULES = (
    ("account_takeover", {"failed_auth", "new_device", "session_anomaly"}),
    ("payment_fraud", {"payment_velocity", "new_beneficiary"}),
    ("ransomware_suspected", {"mass_file_change", "backup_failure", "integrity_alert"}),
    ("ddos_suspected", {"traffic_spike", "service_error"}),
    ("api_abuse", {"api_error_spike", "failed_auth"}),
    ("insider_risk", {"privilege_change", "unusual_export"}),
    ("supply_chain_risk", {"package_anomaly", "integrity_alert"}),
    ("mobile_risk", {"malware_signal", "new_device"}),
    ("sim_change_risk", {"sim_change", "new_device"}),
    ("cloud_risk", {"cloud_config_change", "privilege_change"}),
)
EXTENDED_SIGNALS = set().union(*(signals for _, signals in RULES))


def assess(evidence, version=POLICY_VERSION):
    by_service = {}
    for event in evidence:
        by_service.setdefault(event["service"], set()).add(event["signal"])
    matches = []
    for service, signals in sorted(by_service.items()):
        for category, required in RULES:
            if required <= signals:
                matches.append({"category": category, "service": service,
                                "signals": sorted(required), "policy_version": version})
    return matches


# category: (what happened, what the bank should do). Advice only; nothing is executed.
GUIDANCE = {
    "account_takeover": ("Failed sign-ins, a new device and an unusual session", "Verify the customer on a trusted channel and request step-up authentication"),
    "payment_fraud": ("Rapid payments involving a new beneficiary", "Review the payments and beneficiary before further release"),
    "ransomware_suspected": ("Mass file changes, failed backups and integrity alerts", "Escalate to incident response and check clean backups"),
    "ddos_suspected": ("A traffic spike with service errors", "Escalate to network operations and review traffic filtering"),
    "api_abuse": ("API errors with failed authentication", "Review API clients, credentials and rate limits"),
    "insider_risk": ("A privilege change with an unusual export", "Have an independent reviewer check the access and export"),
    "supply_chain_risk": ("A package anomaly with an integrity alert", "Verify the package origin and affected builds"),
    "mobile_risk": ("A malware signal on a new device", "Verify the device with the customer"),
    "sim_change_risk": ("A SIM change with a new device", "Verify identity without relying on SMS"),
    "cloud_risk": ("A cloud configuration and privilege change", "Review the change against approved requests"),
}


def explain(matches):
    return [{**m, "happened": GUIDANCE[m["category"]][0], "next": GUIDANCE[m["category"]][1],
             "why": "Every required signal arrived on " + m["service"] + " within 15 minutes: " + ", ".join(m["signals"])}
            for m in matches]
