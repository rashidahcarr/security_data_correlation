"""Tests for the Sentinel scenario correlation logic."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from correlate_incidents import correlate, failure_burst_then_success, mfa_fatigue
from generate_sample_data import build_defender_alerts, build_signins


def test_attack_user_produces_one_high_severity_incident():
    incidents = correlate(build_signins(), build_defender_alerts())
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["severity"] == "High"
    assert incident["user"] == "j.rivera@example-agency.gov"
    assert incident["identity_finding"]["failure_count"] == 6
    assert len(incident["linked_defender_alerts"]) == 1
    assert set(incident["mitre_techniques"]) == {"T1059.001", "T1078", "T1110"}


def test_control_user_produces_no_incident():
    incidents = correlate(build_signins(), build_defender_alerts())
    assert all(
        incident["user"] != "a.chen@example-agency.gov"
        for incident in incidents
    )


def test_failure_burst_requires_success_from_same_ip():
    signins = build_signins()
    for row in signins:
        if row["ResultType"] == "0" and row["RiskLevelDuringSignIn"] == "high":
            row["IPAddress"] = "192.0.2.10"
    assert failure_burst_then_success(signins) == []


def test_mfa_fatigue_fires_at_threshold():
    findings = mfa_fatigue(build_signins())
    assert len(findings) == 1
    assert findings[0]["mfa_failure_count"] == 3


def test_no_defender_alert_means_medium_severity():
    incidents = correlate(build_signins(), [])
    assert len(incidents) == 1
    assert incidents[0]["severity"] == "Medium"
