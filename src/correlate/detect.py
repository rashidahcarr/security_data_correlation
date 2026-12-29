"""Detection rules that turn normalized events into alerts.

Every rule is deliberately simple. On their own they are noisy: a forgotten
password looks like brute force, and IT automation looks like an attacker's
PowerShell. Correlation, the next step, is what separates the two.

Each alert records:
    rule, severity (1 low, 2 medium, 3 high), ATT&CK tactic and technique,
    first and last timestamp, the users and hosts used to link it to other
    alerts, a one-line description, and the ids of the events behind it.
"""
from __future__ import annotations

import re

import pandas as pd

SESSION_GAP = pd.Timedelta(minutes=10)

SPRAY_MIN_USERS = 10          # one source failing against this many accounts
BRUTE_MIN_FAILURES = 5        # failures against one account from one source
BRUTE_HIGH_FAILURES = 20
SUCCESS_AFTER_FAILURE = pd.Timedelta(minutes=15)
LARGE_UPLOAD_BYTES = 500 * 1024 * 1024

ENCODED_PS = re.compile(r"powershell.*\s-(e|ec|enc|encodedcommand)\s", re.IGNORECASE)
DISCOVERY = re.compile(r"whoami\s+/all|net\s+group\s+\"?domain admins|nltest\s+/dclist", re.IGNORECASE)


def _alert(rule, severity, tactic, technique, events, users, hosts, description):
    return {
        "rule": rule, "severity": severity, "tactic": tactic, "technique": technique,
        "start": events["ts"].min(), "end": events["ts"].max(),
        "users": sorted({u for u in users if u}), "hosts": sorted({h for h in hosts if h}),
        "sources": sorted(events["source"].unique()),
        "description": description, "event_ids": list(events["event_id"]),
    }


def _sessions(frame: pd.DataFrame):
    """Split time-ordered rows into bursts separated by more than SESSION_GAP."""
    frame = frame.sort_values("ts")
    burst = (frame["ts"].diff() > SESSION_GAP).cumsum()
    return [group for _, group in frame.groupby(burst)]


def failed_login_rules(events: pd.DataFrame) -> list[dict]:
    """Password spraying (one source, many accounts) and brute force (one account)."""
    alerts = []
    failures = events[events["action"] == "logon_failure"]
    for src, by_src in failures.groupby("src_host"):
        for burst in _sessions(by_src):
            targets = burst["user"].nunique()
            if targets >= SPRAY_MIN_USERS:
                alerts.append(_alert(
                    "password_spray", 3, "Credential Access", "T1110.003", burst,
                    users=[],  # targets are victims of the attempt, not links to follow
                    hosts=[src],
                    description=f"{len(burst)} failed logons against {targets} accounts from {src}",
                ))
                continue
            for user, by_user in burst.groupby("user"):
                if len(by_user) >= BRUTE_MIN_FAILURES:
                    external = bool(by_user["src_external"].any())
                    high = len(by_user) >= BRUTE_HIGH_FAILURES or external
                    alerts.append(_alert(
                        "brute_force", 3 if high else 2, "Credential Access", "T1110.001", by_user,
                        users=[user], hosts=[src],
                        description=f"{len(by_user)} failed logons for {user} from {src}"
                                    + (" (external address)" if external else ""),
                    ))
    return alerts


def success_after_failures(events: pd.DataFrame, failure_alerts: list[dict]) -> list[dict]:
    """A logon that succeeds from a source that was just failing."""
    alerts = []
    successes = events[events["action"] == "logon_success"]
    for prior in failure_alerts:
        src = prior["hosts"][0]
        window = successes[
            (successes["src_host"] == src)
            & (successes["ts"] >= prior["start"])
            & (successes["ts"] <= prior["end"] + SUCCESS_AFTER_FAILURE)
        ]
        if prior["rule"] == "brute_force":
            window = window[window["user"].isin(prior["users"])]
        for user, hits in window.groupby("user"):
            first = hits.sort_values("ts").head(1)
            alerts.append(_alert(
                "success_after_failures", 3, "Initial Access", "T1078", first,
                users=[user], hosts=[src],
                description=f"{user} logged on from {src} right after a burst of failed logons there",
            ))
    return alerts


def new_host_access(events: pd.DataFrame, baseline: set[tuple[str, str]]) -> list[dict]:
    """A user logs on to a machine they have no history of using."""
    alerts = []
    successes = events[events["action"] == "logon_success"]
    seen = set()
    for row in successes.itertuples():
        pair = (row.user, row.dst_host)
        if pair in baseline or pair in seen:
            continue
        seen.add(pair)
        one = successes[successes["event_id"] == row.event_id]
        alerts.append(_alert(
            "new_host_access", 2, "Lateral Movement", "T1021", one,
            users=[row.user], hosts=[row.src_host, row.dst_host],
            description=f"{row.user} logged on to {row.dst_host} from {row.src_host} for the first time",
        ))
    return alerts


def process_rules(events: pd.DataFrame) -> list[dict]:
    alerts = []
    procs = events[events["action"] == "process_start"]
    for row in procs.itertuples():
        cmd = row.command_line or ""
        one = procs[procs["event_id"] == row.event_id]
        if ENCODED_PS.search(cmd + " "):
            alerts.append(_alert(
                "encoded_powershell", 3, "Execution", "T1059.001", one,
                users=[row.user], hosts=[row.dst_host],
                description=f"Encoded PowerShell command run by {row.user} on {row.dst_host}",
            ))
        elif DISCOVERY.search(cmd):
            alerts.append(_alert(
                "account_discovery", 1, "Discovery", "T1087", one,
                users=[row.user], hosts=[row.dst_host],
                description=f"Account discovery command by {row.user} on {row.dst_host}: {cmd}",
            ))
    return alerts


def large_external_upload(events: pd.DataFrame) -> list[dict]:
    alerts = []
    conns = events[(events["action"] == "connection") & events["dst_external"]
                   & (events["bytes_out"] >= LARGE_UPLOAD_BYTES)]
    for row in conns.itertuples():
        one = conns[conns["event_id"] == row.event_id]
        alerts.append(_alert(
            "large_external_upload", 3, "Exfiltration", "T1048", one,
            users=[], hosts=[row.src_host],
            description=f"{row.bytes_out / 1e9:.1f} GB sent from {row.src_host} to external address {row.dst_ip}",
        ))
    return alerts


def run_rules(events: pd.DataFrame, baseline: set[tuple[str, str]]) -> pd.DataFrame:
    failure_alerts = failed_login_rules(events)
    alerts = (
        failure_alerts
        + success_after_failures(events, failure_alerts)
        + new_host_access(events, baseline)
        + process_rules(events)
        + large_external_upload(events)
    )
    # Naming the columns keeps a quiet day with no alerts from failing on the sort.
    columns = ["rule", "severity", "tactic", "technique", "start", "end", "users", "hosts",
               "sources", "description", "event_ids"]
    table = pd.DataFrame(alerts, columns=columns).sort_values("start", kind="stable").reset_index(drop=True)
    table.insert(0, "alert_id", [f"A{i + 1:03d}" for i in range(len(table))])
    return table
