"""Generate deterministic synthetic Entra ID and Defender sample logs.

The records are shaped after the Microsoft Sentinel SigninLogs table and the
Microsoft Defender AlertInfo table. Every identity, device, and address is
fictional. IP addresses use the RFC 5737 documentation ranges.
"""

import json
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

ATTACK_USER = "j.rivera@example-agency.gov"
CONTROL_USER = "a.chen@example-agency.gov"
ATTACKER_IP = "203.0.113.45"
OFFICE_IP = "198.51.100.20"
HOME_IP = "192.0.2.88"


def signin(time, user, ip, location, result_type, risk="none",
           conditional_access="success", app="Microsoft 365"):
    return {
        "TimeGenerated": time,
        "UserPrincipalName": user,
        "IPAddress": ip,
        "Location": location,
        "AppDisplayName": app,
        "ResultType": result_type,
        "RiskLevelDuringSignIn": risk,
        "RiskState": "atRisk" if risk in ("medium", "high") else "none",
        "ConditionalAccessStatus": conditional_access,
        "ClientAppUsed": "Browser",
    }


def build_signins():
    rows = []
    # Control user: ordinary morning sign-in, no failures, no risk.
    rows.append(signin("2026-12-29T13:02:11Z", CONTROL_USER, OFFICE_IP,
                       "Baltimore, Maryland, US", "0", risk="low"))
    rows.append(signin("2026-12-29T13:05:40Z", CONTROL_USER, OFFICE_IP,
                       "Baltimore, Maryland, US", "0", risk="low",
                       app="SharePoint Online"))
    # Attack user, normal sign-in earlier the same morning.
    rows.append(signin("2026-12-29T12:48:03Z", ATTACK_USER, OFFICE_IP,
                       "Baltimore, Maryland, US", "0", risk="low"))
    # Password spray from an unfamiliar network: six failures, then success.
    # ResultType 50126 is the Entra ID invalid username or password error.
    for minute in (14, 15, 16, 17, 18, 19):
        rows.append(signin(f"2026-12-29T14:{minute:02d}:22Z", ATTACK_USER,
                           ATTACKER_IP, "Frankfurt, Hesse, DE", "50126",
                           risk="medium", conditional_access="notApplied"))
    # Three MFA failures before the attacker gets through.
    # ResultType 500121 is an authentication failure during strong auth.
    for minute in (21, 22, 23):
        rows.append(signin(f"2026-12-29T14:{minute:02d}:09Z", ATTACK_USER,
                           ATTACKER_IP, "Frankfurt, Hesse, DE", "500121",
                           risk="high", conditional_access="failure"))
    rows.append(signin("2026-12-29T14:24:51Z", ATTACK_USER, ATTACKER_IP,
                       "Frankfurt, Hesse, DE", "0", risk="high"))
    # Later benign sign-in for the control user from home.
    rows.append(signin("2026-12-29T22:11:37Z", CONTROL_USER, HOME_IP,
                       "Annapolis, Maryland, US", "0", risk="low"))
    rows.sort(key=lambda row: row["TimeGenerated"])
    return rows


def build_defender_alerts():
    return [
        {
            "TimeGenerated": "2026-12-29T15:03:18Z",
            "AlertId": "synthetic-alert-0001",
            "Title": "Suspicious encoded PowerShell command line",
            "Severity": "Medium",
            "Category": "Execution",
            "DeviceName": "AGENCY-WS-0142",
            "AccountUpn": ATTACK_USER,
            "MitreTechniques": ["T1059.001"],
            "Evidence": {
                "ProcessCommandLine": "powershell.exe -EncodedCommand <redacted synthetic payload>",
                "InitiatingProcess": "winword.exe",
            },
        }
    ]


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def main():
    write_jsonl(DATA_DIR / "signin_logs_sample.jsonl", build_signins())
    write_jsonl(DATA_DIR / "defender_alerts_sample.jsonl", build_defender_alerts())
    print(f"Wrote sample data to {DATA_DIR}")


if __name__ == "__main__":
    main()
