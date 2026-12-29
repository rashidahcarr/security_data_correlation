import pandas as pd

from correlate.correlate import build_incidents, score
from correlate.detect import failed_login_rules, process_rules, run_rules


def _events(rows):
    base = {"source": "auth", "user": None, "src_host": None, "dst_host": None,
            "src_external": False, "command_line": None, "process": None}
    frame = pd.DataFrame([{**base, **r, "event_id": f"t:{i}"} for i, r in enumerate(rows)])
    frame["ts"] = pd.to_datetime(frame["ts"], utc=True)
    return frame


def test_spray_and_brute_force_are_told_apart():
    spray = [{"ts": f"2026-03-03T10:00:{i:02d}Z", "action": "logon_failure", "user": f"u{i}", "src_host": "WS-1"}
             for i in range(12)]
    brute = [{"ts": f"2026-03-03T11:00:{i:02d}Z", "action": "logon_failure", "user": "bob", "src_host": "WS-2"}
             for i in range(6)]
    rules = [a["rule"] for a in failed_login_rules(_events(spray + brute))]
    assert sorted(rules) == ["brute_force", "password_spray"]


def test_a_few_typos_do_not_alert():
    rows = [{"ts": f"2026-03-03T10:00:{i:02d}Z", "action": "logon_failure", "user": "bob", "src_host": "WS-2"}
            for i in range(3)]
    assert failed_login_rules(_events(rows)) == []


def test_encoded_powershell_is_flagged_but_plain_is_not():
    rows = [
        {"ts": "2026-03-03T10:00:00Z", "source": "endpoint", "action": "process_start", "user": "a",
         "dst_host": "H", "command_line": "powershell.exe -w hidden -enc AAAA"},
        {"ts": "2026-03-03T10:01:00Z", "source": "endpoint", "action": "process_start", "user": "a",
         "dst_host": "H", "command_line": "powershell.exe -Command Get-Service"},
    ]
    assert [a["rule"] for a in process_rules(_events(rows))] == ["encoded_powershell"]


def _alerts(rows):
    frame = pd.DataFrame(rows)
    frame["start"] = pd.to_datetime(frame["start"], utc=True)
    frame["end"] = frame["start"]
    frame["alert_id"] = [f"A{i}" for i in range(len(frame))]
    for col, value in {"severity": 2, "tactic": "X", "technique": "T0", "rule": "r", "description": "d"}.items():
        if col not in frame:
            frame[col] = value
    frame["sources"] = [["auth"]] * len(frame)
    return frame


def test_links_chain_through_shared_entities():
    alerts = _alerts([
        {"start": "2026-03-03T10:00Z", "users": [], "hosts": ["WS-1"]},
        {"start": "2026-03-03T10:20Z", "users": ["bob"], "hosts": ["WS-1"]},
        {"start": "2026-03-03T10:40Z", "users": ["bob"], "hosts": ["DB-1"]},
        {"start": "2026-03-03T10:50Z", "users": ["eve"], "hosts": ["WS-9"]},
    ])
    incidents = build_incidents(alerts, hub_hosts=set(), window=pd.Timedelta(minutes=30))
    assert sorted(i["alert_count"] for i in incidents) == [1, 3]


def test_time_window_and_hubs_keep_unrelated_alerts_apart():
    alerts = _alerts([
        {"start": "2026-03-03T01:00Z", "users": ["bob"], "hosts": ["DC-01"]},
        {"start": "2026-03-03T01:05Z", "users": ["eve"], "hosts": ["DC-01"]},   # only a hub in common
        {"start": "2026-03-03T09:00Z", "users": ["bob"], "hosts": ["WS-1"]},    # same user, hours later
    ])
    incidents = build_incidents(alerts, hub_hosts={"DC-01"}, window=pd.Timedelta(minutes=30))
    assert len(incidents) == 3


def test_more_stages_and_sources_score_higher():
    one = _alerts([{"start": "2026-03-03T10:00Z", "users": [], "hosts": ["H"], "severity": 3}])
    two = _alerts([
        {"start": "2026-03-03T10:00Z", "users": [], "hosts": ["H"], "severity": 2, "tactic": "A"},
        {"start": "2026-03-03T10:05Z", "users": [], "hosts": ["H"], "severity": 1, "tactic": "B"},
    ])
    assert score(two) > score(one)


def test_a_quiet_day_with_no_alerts_does_not_crash():
    quiet = _events([
        {"ts": "2026-03-03T09:00:00Z", "action": "logon_success", "user": "bob", "src_host": "WS-2", "dst_host": "WS-2"},
    ])
    quiet["dst_external"] = False
    quiet["bytes_out"] = None
    alerts = run_rules(quiet, baseline={("bob", "WS-2")})
    assert len(alerts) == 0
    assert list(alerts.columns)[0] == "alert_id"
    assert build_incidents(alerts, hub_hosts=set()) == []
