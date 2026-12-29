"""Grade the incidents against the simulator's answer key."""
from __future__ import annotations

import pandas as pd


def label_alerts(alerts: pd.DataFrame, truth: dict) -> pd.DataFrame:
    """Mark each alert with the attack and stages behind it, if any."""
    attacks, stages = [], []
    for ids in alerts["event_ids"]:
        hits = [truth[i] for i in ids if i in truth]
        attacks.append(hits[0]["attack"] if hits else None)
        stages.append(sorted({h["stage"] for h in hits}))
    return alerts.assign(attack=attacks, stages=stages)


def evaluate(alerts: pd.DataFrame, incidents: list[dict], truth: dict) -> dict:
    labeled = label_alerts(alerts, truth)
    incident_of = {aid: inc for inc in incidents for aid in inc["alert_ids"]}
    true_stages: dict[str, set] = {}
    for item in truth.values():
        true_stages.setdefault(item["attack"], set()).add(item["stage"])

    attacks = {}
    for attack, stages in sorted(true_stages.items()):
        mine = labeled[labeled["attack"] == attack]
        detected = {s for row in mine["stages"] for s in row}
        if mine.empty:
            attacks[attack] = {"stages_total": len(stages), "stages_detected": 0, "detected": False}
            continue
        counts = mine["alert_id"].map(lambda a: incident_of[a]["incident_id"]).value_counts()
        best = next(inc for inc in incidents if inc["incident_id"] == counts.index[0])
        in_best = set(best["alert_ids"])
        attacks[attack] = {
            "detected": True,
            "stages_total": len(stages),
            "stages_detected": len(detected),
            "stages_missed": sorted(stages - detected),
            "attack_alerts": int(len(mine)),
            "incidents_spanned": int(len(counts)),
            "incident_id": best["incident_id"],
            "incident_rank": best["rank"],
            "incident_priority": best["priority"],
            # Share of the attack's alerts that landed together in one incident.
            "completeness": round(float(counts.iloc[0] / len(mine)), 3),
            # Share of that incident's alerts that really belong to the attack.
            "purity": round(float(mine["alert_id"].isin(in_best).sum() / len(in_best)), 3),
        }

    malicious_alerts = set(labeled.loc[labeled["attack"].notna(), "alert_id"])
    benign_incidents = [inc for inc in incidents if not set(inc["alert_ids"]) & malicious_alerts]
    return {
        "events": None,
        "alerts": int(len(alerts)),
        "malicious_alerts": len(malicious_alerts),
        "benign_alerts": int(len(alerts)) - len(malicious_alerts),
        "incidents": len(incidents),
        "benign_incidents": len(benign_incidents),
        "highest_benign_rank": min((inc["rank"] for inc in benign_incidents), default=None),
        "highest_benign_priority": min(
            (inc for inc in benign_incidents), key=lambda inc: inc["rank"], default={}
        ).get("priority"),
        "attacks": attacks,
    }
