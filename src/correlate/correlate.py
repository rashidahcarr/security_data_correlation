"""Group related alerts into incidents and score them.

Two alerts are linked when they share a user or a host and happen within the
correlation window of each other. Links chain: if A links to B and B links to
C, all three land in one incident even if A and C share nothing directly. That
is how a password spray on one machine ends up in the same incident as a data
upload from a different machine an hour later.

Shared infrastructure is not used for linking. Nearly everything touches a
domain controller, so linking through it would merge unrelated activity into
one giant incident.
"""
from __future__ import annotations

import pandas as pd

WINDOW = pd.Timedelta(minutes=90)
HUB_ROLES = {"domain_controller"}


def _link_keys(alert, hub_hosts: set[str]) -> set[str]:
    keys = {f"user:{u}" for u in alert.users}
    keys |= {f"host:{h}" for h in alert.hosts if h not in hub_hosts}
    return keys


def group_alerts(alerts: pd.DataFrame, hub_hosts: set[str], window: pd.Timedelta = WINDOW) -> list[list[int]]:
    """Return groups of alert row positions. Union-find over shared entities."""
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    rows = list(alerts.itertuples())
    keys = [_link_keys(r, hub_hosts) for r in rows]
    for i in range(len(rows)):
        for j in range(i + 1, len(rows)):
            if not keys[i] & keys[j]:
                continue
            gap = max(rows[i].start, rows[j].start) - min(rows[i].end, rows[j].end)
            if gap <= window:
                parent[find(i)] = find(j)

    groups: dict[int, list[int]] = {}
    for i in range(len(rows)):
        groups.setdefault(find(i), []).append(i)
    return list(groups.values())


def score(members: pd.DataFrame) -> float:
    """Severity, widened by how many attack stages and log sources agree.

    One loud alert is weak evidence. Several different kinds of suspicious
    behaviour, seen by different sensors and tied to the same user or host,
    is strong evidence.
    """
    severity = members["severity"].sum()
    tactics = members["tactic"].nunique()
    sources = len({s for row in members["sources"] for s in row})
    return float(severity * (1 + 0.5 * (tactics - 1)) * (1 + 0.25 * (sources - 1)))


def priority(value: float) -> str:
    if value >= 25:
        return "critical"
    if value >= 10:
        return "high"
    if value >= 5:
        return "medium"
    return "low"


def build_incidents(alerts: pd.DataFrame, hub_hosts: set[str], window: pd.Timedelta = WINDOW) -> list[dict]:
    incidents = []
    for positions in group_alerts(alerts, hub_hosts, window):
        members = alerts.iloc[positions].sort_values("start")
        value = score(members)
        incidents.append({
            "score": round(value, 1),
            "priority": priority(value),
            "start": members["start"].min(),
            "end": members["end"].max(),
            "alert_count": len(members),
            "alert_ids": list(members["alert_id"]),
            "rules": sorted(members["rule"].unique()),
            "tactics": list(dict.fromkeys(members["tactic"])),   # in order of appearance
            "techniques": sorted(members["technique"].unique()),
            "users": sorted({u for row in members["users"] for u in row}),
            "hosts": sorted({h for row in members["hosts"] for h in row}),
            "sources": sorted({s for row in members["sources"] for s in row}),
            "timeline": [
                {"time": a.start.strftime("%H:%M:%S"), "alert_id": a.alert_id, "rule": a.rule,
                 "severity": a.severity, "description": a.description}
                for a in members.itertuples()
            ],
        })
    incidents.sort(key=lambda inc: (-inc["score"], inc["start"]))
    for rank, incident in enumerate(incidents, start=1):
        incident["incident_id"] = f"INC-{rank:03d}"
        incident["rank"] = rank
    return incidents
