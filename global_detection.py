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
