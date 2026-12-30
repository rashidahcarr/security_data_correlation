"""Correlate synthetic Entra ID and Defender signals into incidents.

This mirrors the KQL rules in ../kql so the scenario can be verified without
a Microsoft Sentinel workspace. Thresholds match the queries: five or more
sign-in failures in 30 minutes before a success, three or more MFA failures
in 15 minutes, and a 90 minute identity-to-endpoint correlation window.
"""

import json
from datetime import datetime, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
FAILURE_BURST_THRESHOLD = 5
FAILURE_BURST_WINDOW = timedelta(minutes=30)
MFA_FAILURE_THRESHOLD = 3
MFA_FAILURE_WINDOW = timedelta(minutes=15)
CORRELATION_WINDOW = timedelta(minutes=90)
PASSWORD_FAILURE = "50126"
MFA_FAILURE = "500121"
SUCCESS = "0"


def parse_time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def load_jsonl(path):
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def failure_burst_then_success(signins):
    """Return one finding per user with a failure burst ending in success."""
    findings = []
    by_user = {}
    for row in signins:
        by_user.setdefault(row["UserPrincipalName"], []).append(row)
    for user, rows in by_user.items():
        rows.sort(key=lambda row: row["TimeGenerated"])
        for row in rows:
            if row["ResultType"] != SUCCESS:
                continue
            success_time = parse_time(row["TimeGenerated"])
            failures = [
                item for item in rows
                if item["ResultType"] == PASSWORD_FAILURE
                and item["IPAddress"] == row["IPAddress"]
                and success_time - FAILURE_BURST_WINDOW
                <= parse_time(item["TimeGenerated"]) < success_time
            ]
            if len(failures) >= FAILURE_BURST_THRESHOLD:
                findings.append({
                    "rule": "Entra failure burst then success",
                    "user": user,
                    "ip": row["IPAddress"],
                    "location": row["Location"],
                    "failure_count": len(failures),
                    "success_time": row["TimeGenerated"],
                    "risk_level": row["RiskLevelDuringSignIn"],
                    "mitre": ["T1110", "T1078"],
                })
    return findings


def mfa_fatigue(signins):
    findings = []
    by_user = {}
    for row in signins:
        if row["ResultType"] == MFA_FAILURE:
            by_user.setdefault(row["UserPrincipalName"], []).append(row)
    for user, rows in by_user.items():
        rows.sort(key=lambda row: row["TimeGenerated"])
        for index, row in enumerate(rows):
            start = parse_time(row["TimeGenerated"])
            window = [
                item for item in rows[index:]
                if parse_time(item["TimeGenerated"]) - start <= MFA_FAILURE_WINDOW
            ]
            if len(window) >= MFA_FAILURE_THRESHOLD:
                findings.append({
                    "rule": "Entra MFA fatigue",
                    "user": user,
                    "mfa_failure_count": len(window),
                    "first_failure_time": row["TimeGenerated"],
                    "mitre": ["T1621"],
                })
                break
    return findings


def correlate(signins, defender_alerts):
    """Join identity findings to Defender alerts on user within 90 minutes."""
    incidents = []
    for finding in failure_burst_then_success(signins):
        success_time = parse_time(finding["success_time"])
        linked_alerts = [
            alert for alert in defender_alerts
            if alert["AccountUpn"] == finding["user"]
            and success_time <= parse_time(alert["TimeGenerated"])
            <= success_time + CORRELATION_WINDOW
        ]
        severity = "High" if linked_alerts else "Medium"
        incidents.append({
            "incident_title": (
                "Possible account takeover: risky sign-in followed by "
                "endpoint execution"
                if linked_alerts else
                "Possible account takeover: failure burst then success"
            ),
            "severity": severity,
            "status": "New",
            "user": finding["user"],
            "source_ip": finding["ip"],
            "source_location": finding["location"],
            "identity_finding": finding,
            "linked_defender_alerts": linked_alerts,
            "mitre_techniques": sorted(
                set(finding["mitre"])
                | {technique for alert in linked_alerts
                   for technique in alert.get("MitreTechniques", [])}
            ),
            "analyst_summary": (
                f"{finding['failure_count']} failed sign-ins from "
                f"{finding['ip']} ({finding['location']}) were followed by a "
                f"successful {finding['risk_level']} risk sign-in for "
                f"{finding['user']} at {finding['success_time']}."
                + (
                    f" Defender raised {len(linked_alerts)} alert(s) on the "
                    "user's device within 90 minutes. Treat as possible "
                    "account takeover pending analyst review."
                    if linked_alerts else
                    " No linked endpoint alert in the correlation window."
                )
            ),
            "recommended_actions": [
                "Confirm with the user whether the sign-in was theirs",
                "Revoke refresh tokens and require password reset if unconfirmed",
                "Isolate the device only after analyst approval",
                "Hunt for mailbox rules and OAuth grants created after the sign-in",
            ],
            "human_decision_point": (
                "No account or device action is automated. An analyst "
                "confirms the activity before containment."
            ),
            "data_note": "Synthetic lab data. No production or client data.",
        })
    return incidents


def main():
    signins = load_jsonl(BASE_DIR / "data" / "signin_logs_sample.jsonl")
    alerts = load_jsonl(BASE_DIR / "data" / "defender_alerts_sample.jsonl")
    incidents = correlate(signins, alerts)
    output = BASE_DIR / "results" / "incident_example.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(incidents, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(incidents)} incident(s) to {output}")
    for incident in incidents:
        print(f"- [{incident['severity']}] {incident['incident_title']}")


if __name__ == "__main__":
    main()
