"""Turn three differently shaped log sources into one common schema.

Each source disagrees with the others on almost everything: timestamp format,
how a user is written, whether a machine is a name or an address. Correlation
is impossible until those are reconciled, so this module is where most of the
real work happens.

Common schema, one row per event:

    event_id      "<source>:<original record id>", traceable back to the raw log
    ts            timezone-aware UTC timestamp
    source        auth | network | endpoint
    action        logon_success | logon_failure | connection | process_start
    user          lowercase account name without domain, or None
    src_host      where the activity came from (hostname, or the address if unknown)
    dst_host      where the activity landed
    src_ip, dst_ip
    dst_port
    bytes_out     bytes sent by the source (network only)
    process       lowercase executable name (endpoint only)
    command_line  full command line (endpoint only)
    dst_external  True when the destination is outside the internal network
    src_external  True when the source is outside the internal network
"""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pandas as pd

COLUMNS = [
    "event_id", "ts", "source", "action", "user", "src_host", "dst_host",
    "src_ip", "dst_ip", "dst_port", "bytes_out", "process", "command_line",
    "dst_external", "src_external",
]
INTERNAL = ipaddress.ip_network("10.0.0.0/8")


def is_external(ip) -> bool:
    if ip is None or ip != ip or ip in ("", "-"):
        return False
    try:
        return ipaddress.ip_address(ip) not in INTERNAL
    except ValueError:
        return False


def clean_host(name) -> str | None:
    """'db-01', 'DB-01.corp.example' and ' DB-01 ' all become 'DB-01'."""
    if name is None or name != name:
        return None
    name = str(name).strip()
    if name in ("", "-"):
        return None
    return name.split(".")[0].upper()


def clean_user(name) -> str | None:
    """'CORP\\Ana.Abbott' and 'ana.abbott@corp.example' both become 'ana.abbott'."""
    if name is None or name != name:
        return None
    name = str(name).strip()
    if name in ("", "-"):
        return None
    return name.split("\\")[-1].split("@")[0].lower()


class Assets:
    """Host inventory, used to turn addresses into names."""

    def __init__(self, path: str | Path):
        table = pd.read_csv(path)
        table["hostname"] = table["hostname"].map(clean_host)
        self.by_ip = dict(zip(table["ip"], table["hostname"]))
        self.role = dict(zip(table["hostname"], table["role"]))

    def host_for(self, ip, fallback=None):
        """Prefer the inventory, then any name the log gave, then the address."""
        return self.by_ip.get(ip) or clean_host(fallback) or (ip if ip not in (None, "", "-") else None)


def _read_jsonl(path) -> list[dict]:
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def normalize_auth(path, assets: Assets) -> pd.DataFrame:
    rows = []
    for r in _read_jsonl(path):
        if r["EventID"] not in (4624, 4625):
            continue
        src_ip = r.get("IpAddress")
        rows.append({
            "event_id": f"auth:{r['EventRecordID']}",
            "ts": pd.to_datetime(r["TimeCreated"], utc=True),
            "source": "auth",
            "action": "logon_success" if r["EventID"] == 4624 else "logon_failure",
            "user": clean_user(r.get("TargetUserName")),
            "src_host": assets.host_for(src_ip, r.get("WorkstationName")),
            "dst_host": clean_host(r.get("Computer")),
            "src_ip": src_ip,
            "src_external": is_external(src_ip),
        })
    return pd.DataFrame(rows)


def normalize_network(path, assets: Assets) -> pd.DataFrame:
    raw = pd.read_csv(path)
    return pd.DataFrame({
        "event_id": "network:" + raw["uid"].astype(str),
        "ts": pd.to_datetime(raw["ts"].astype(float), unit="s", utc=True),
        "source": "network",
        "action": "connection",
        "src_host": raw["id.orig_h"].map(assets.host_for),
        "dst_host": raw["id.resp_h"].map(assets.host_for),
        "src_ip": raw["id.orig_h"],
        "dst_ip": raw["id.resp_h"],
        "dst_port": raw["id.resp_p"],
        "bytes_out": raw["orig_bytes"],
        "dst_external": raw["id.resp_h"].map(is_external),
        "src_external": raw["id.orig_h"].map(is_external),
    })


def normalize_endpoint(path, assets: Assets) -> pd.DataFrame:
    rows = []
    for r in _read_jsonl(path):
        if r["EventID"] != 1:
            continue
        host = clean_host(r.get("Computer"))
        rows.append({
            "event_id": f"endpoint:{r['RecordID']}",
            "ts": pd.to_datetime(r["UtcTime"], format="%Y-%m-%d %H:%M:%S.%f", utc=True),
            "source": "endpoint",
            "action": "process_start",
            "user": clean_user(r.get("User")),
            "src_host": host,
            "dst_host": host,
            "process": r["Image"].replace("\\", "/").split("/")[-1].lower(),
            "command_line": r.get("CommandLine"),
        })
    return pd.DataFrame(rows)


def normalize_all(data_dir: str | Path) -> tuple[pd.DataFrame, Assets]:
    data_dir = Path(data_dir)
    assets = Assets(data_dir / "assets.csv")
    frames = [
        normalize_auth(data_dir / "raw" / "auth_windows.jsonl", assets),
        normalize_network(data_dir / "raw" / "network_zeek.csv", assets),
        normalize_endpoint(data_dir / "raw" / "endpoint_sysmon.jsonl", assets),
    ]
    events = pd.concat([f.reindex(columns=COLUMNS) for f in frames], ignore_index=True)
    for col in ("dst_external", "src_external"):
        events[col] = events[col].fillna(False).astype(bool)
    return events.sort_values("ts", kind="stable").reset_index(drop=True), assets
