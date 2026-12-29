"""Generate one day of synthetic security logs with two planted attacks.

Everything here is made up: the company, the users, the hosts, the addresses.
The point is to produce three log sources in three different formats, with
realistic background noise, benign activity that looks suspicious, and a
known answer key to grade the correlation against.

Outputs (in ``data/``):
    raw/auth_windows.jsonl     Windows Security style logon events (4624/4625)
    raw/network_zeek.csv       Zeek conn.log style connection records
    raw/endpoint_sysmon.jsonl  Sysmon style process creation events
    assets.csv                 host inventory: name, address, role, owner
    baseline_access.csv        which users normally log on to which hosts
    ground_truth.json          which raw records belong to which attack stage

The raw logs carry no labels. Only ``ground_truth.json`` does.
"""
from __future__ import annotations

import argparse
import base64
import csv
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

DAY = datetime(2026, 3, 3, tzinfo=timezone.utc)
DOMAIN = "corp.example"

FIRST = ["ana", "ben", "cara", "dev", "eli", "fay", "gus", "hana", "ian", "jo",
         "kai", "lea", "max", "nia", "omar", "pia", "quinn", "ravi", "sara", "tom"]
LAST = ["abbott", "bose", "cruz", "diaz", "evans", "ford", "gray", "hale", "ito", "jain"]

SERVERS = [
    ("DC-01", "10.10.0.10", "domain_controller"),
    ("FS-01", "10.10.0.20", "file_server"),
    ("APP-01", "10.10.0.30", "app_server"),
    ("DB-01", "10.10.0.40", "database"),
    ("WEB-01", "10.10.0.50", "web_server"),
    ("BKP-01", "10.10.0.60", "backup"),
]
SERVER_PORT = {"FS-01": 445, "APP-01": 443, "DB-01": 1433, "DC-01": 389, "WEB-01": 443, "BKP-01": 445}
# Documentation address ranges stand in for the internet.
WEB_IPS = [f"192.0.2.{i}" for i in range(10, 40)]
CLOUD_STORAGE_IP = "192.0.2.80"
EXFIL_IP = "203.0.113.50"
BRUTE_FORCE_IP = "198.51.100.23"

BENIGN_PROCS = [
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe --type=renderer"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "OUTLOOK.EXE"),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "EXCEL.EXE /e"),
    ("C:\\Windows\\System32\\notepad.exe", "notepad.exe notes.txt"),
    ("C:\\Program Files\\Microsoft Teams\\Teams.exe", "Teams.exe"),
]
FOOTHOLD = 17   # index of the workstation the attacker starts from
VICTIM = 6      # index of the user whose account is taken over
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def _encode(command: str) -> str:
    return base64.b64encode(command.encode("utf-16-le")).decode()


class Simulator:
    def __init__(self, seed: int = 7):
        self.rng = np.random.default_rng(seed)
        self.auth, self.net, self.proc = [], [], []
        self.truth: dict[str, dict] = {}
        self.users = [f"{FIRST[i % 20]}.{LAST[(i + i // 20) % 10]}" for i in range(40)]
        self.workstations = [(f"WS-{i + 1:03d}", f"10.10.1.{i + 1}") for i in range(len(self.users))]
        self.ip = {name: ip for name, ip, _ in SERVERS} | dict(self.workstations)
        self.admins = self.users[:3]
        self.baseline = self._build_baseline()

    # ------------------------------------------------------------------ setup
    def _build_baseline(self) -> dict[str, set[str]]:
        baseline = {}
        for i, user in enumerate(self.users):
            hosts = {self.workstations[i][0], "FS-01"}
            if i % 5 < 3:
                hosts.add("APP-01")
            if i % 8 == 0:
                hosts.add("DB-01")
            baseline[user] = hosts
        for admin in self.admins:
            baseline[admin] |= {name for name, _, _ in SERVERS}
        baseline["svc_backup"] = {"BKP-01", "FS-01", "DB-01"}
        # The account the attacker will take over normally touches very little.
        baseline[self.users[VICTIM]] = {self.workstations[VICTIM][0], "FS-01"}
        return baseline

    # --------------------------------------------------------------- emitters
    def _label(self, source: str, record_id, label):
        if label:
            self.truth[f"{source}:{record_id}"] = {"attack": label[0], "stage": label[1]}

    def logon(self, ts, user, dst, src_host=None, src_ip=None, ok=True, logon_type=3, label=None):
        rid = len(self.auth) + 1
        self.auth.append({
            "EventRecordID": rid,
            "TimeCreated": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "EventID": 4624 if ok else 4625,
            "Computer": f"{dst}.{DOMAIN}",
            "TargetUserName": user,
            "IpAddress": src_ip or self.ip[src_host],
            "WorkstationName": src_host or "-",
            "LogonType": logon_type,
            "Status": "0x0" if ok else "0xC000006D",
        })
        self._label("auth", rid, label)

    def conn(self, ts, src_ip, dst_ip, port, out_bytes, in_bytes, duration, label=None):
        rid = f"C{len(self.net) + 1:06d}"
        self.net.append({
            "ts": f"{ts.timestamp():.3f}", "uid": rid, "id.orig_h": src_ip,
            "id.orig_p": int(self.rng.integers(49152, 65535)), "id.resp_h": dst_ip,
            "id.resp_p": port, "proto": "tcp", "service": "ssl" if port == 443 else "-",
            "duration": f"{duration:.2f}", "orig_bytes": int(out_bytes),
            "resp_bytes": int(in_bytes), "conn_state": "SF",
        })
        self._label("network", rid, label)

    def process(self, ts, host, user, image, command_line, parent="C:\\Windows\\explorer.exe", label=None):
        rid = len(self.proc) + 1
        self.proc.append({
            "RecordID": rid,
            "UtcTime": ts.strftime("%Y-%m-%d %H:%M:%S.") + f"{ts.microsecond // 1000:03d}",
            "EventID": 1,
            "Computer": host.lower(),          # endpoint agent reports lowercase names
            "User": f"CORP\\{user}",
            "Image": image,
            "CommandLine": command_line,
            "ParentImage": parent,
        })
        self._label("endpoint", rid, label)

    def at(self, hour, minute=0, second=0):
        return DAY + timedelta(hours=hour, minutes=minute, seconds=second)

    # ------------------------------------------------------------- background
    def background(self):
        rng = self.rng
        for i, user in enumerate(self.users):
            ws, ws_ip = self.workstations[i]
            start = self.at(8) + timedelta(minutes=float(rng.uniform(0, 90)))
            if rng.random() < 0.08:  # a mistyped password
                self.logon(start - timedelta(seconds=20), user, ws, ws, ok=False, logon_type=2)
            self.logon(start, user, ws, ws, logon_type=2)
            end = start + timedelta(hours=float(rng.uniform(8, 9.5)))
            span = (end - start).total_seconds()

            servers = sorted(self.baseline[user] - {ws})
            for _ in range(int(rng.poisson(8))):
                ts = start + timedelta(seconds=float(rng.uniform(60, span)))
                server = servers[int(rng.integers(len(servers)))]
                self.logon(ts, user, server, ws)
                self.conn(ts + timedelta(seconds=1), ws_ip, self.ip[server], SERVER_PORT[server],
                          rng.lognormal(10, 1.2), rng.lognormal(12, 1.5), rng.uniform(1, 120))
            for _ in range(int(rng.poisson(25))):
                ts = start + timedelta(seconds=float(rng.uniform(60, span)))
                self.conn(ts, ws_ip, WEB_IPS[int(rng.integers(len(WEB_IPS)))], 443,
                          rng.lognormal(9, 1.0), rng.lognormal(13, 1.5), rng.uniform(0.5, 60))
            for _ in range(int(rng.poisson(12))):
                ts = start + timedelta(seconds=float(rng.uniform(60, span)))
                image, cmd = BENIGN_PROCS[int(rng.integers(len(BENIGN_PROCS)))]
                self.process(ts, ws, user, image, cmd)

        # Administrators run ordinary PowerShell on servers.
        for admin in self.admins:
            ws = self.workstations[self.users.index(admin)][0]
            for _ in range(6):
                ts = self.at(9) + timedelta(minutes=float(rng.uniform(0, 480)))
                server = ["FS-01", "APP-01", "DB-01", "WEB-01"][int(rng.integers(4))]
                self.logon(ts, admin, server, ws)
                self.process(ts + timedelta(seconds=30), server, admin, POWERSHELL,
                             "powershell.exe -Command Get-Service | Where-Object Status -eq Running")

        # Nightly backup: large, but internal and expected.
        for server in ("FS-01", "DB-01"):
            ts = self.at(1, 0 if server == "FS-01" else 20)
            self.logon(ts, "svc_backup", server, "BKP-01")
            self.conn(ts + timedelta(seconds=5), self.ip[server], self.ip["BKP-01"], 445,
                      4.0e10, 2.0e6, 2400)

    def benign_lookalikes(self):
        """Legitimate activity that trips detection rules. Not in ground truth."""
        # 1. Someone forgot their password after a long weekend.
        user = self.users[12]
        ws = self.workstations[12][0]
        for k in range(6):
            self.logon(self.at(9, 5, k * 15), user, ws, ws, ok=False, logon_type=2)
        self.logon(self.at(9, 7), user, ws, ws, logon_type=2)
        # 2. IT automation that happens to use an encoded PowerShell command.
        admin = self.admins[1]
        self.logon(self.at(10, 30), admin, "APP-01", self.workstations[1][0])
        self.process(self.at(10, 30, 40), "APP-01", admin, POWERSHELL,
                     f"powershell.exe -NoProfile -EncodedCommand {_encode('Get-ChildItem C:/inetpub/logs')}",
                     parent="C:\\Windows\\System32\\svchost.exe")
        # 3. A large upload to sanctioned cloud storage.
        self.conn(self.at(11, 15), self.workstations[20][1], CLOUD_STORAGE_IP, 443, 8.0e8, 4.0e5, 900)

    # ---------------------------------------------------------------- attacks
    def attack_account_takeover(self):
        """Spray, compromise, lateral movement, execution, exfiltration."""
        A = "account_takeover"
        foothold, foothold_ip = self.workstations[FOOTHOLD]
        victim = self.users[VICTIM]

        targets = [u for u in self.users if u not in (self.users[FOOTHOLD], victim)][:24] + [victim]
        for k, target in enumerate(targets):
            self.logon(self.at(14, 2) + timedelta(seconds=k * 19), target, "DC-01", foothold,
                       ok=False, label=(A, "1_password_spray"))
        self.logon(self.at(14, 11), victim, "DC-01", foothold, label=(A, "2_account_compromise"))

        for minute, server in ((20, "FS-01"), (27, "APP-01"), (34, "DB-01")):
            self.logon(self.at(14, minute), victim, server, foothold, label=(A, "3_lateral_movement"))
            self.conn(self.at(14, minute, 2), foothold_ip, self.ip[server], SERVER_PORT[server],
                      5.0e4, 3.0e6, 300, label=(A, "3_lateral_movement"))

        self.process(self.at(14, 45), "DB-01", victim, "C:\\Windows\\System32\\whoami.exe",
                     "whoami /all", parent=POWERSHELL, label=(A, "4_execution"))
        self.process(self.at(14, 46), "DB-01", victim, "C:\\Windows\\System32\\net.exe",
                     'net group "Domain Admins" /domain', parent=POWERSHELL, label=(A, "4_execution"))
        self.process(self.at(14, 48), "DB-01", victim, POWERSHELL,
                     f"powershell.exe -w hidden -enc {_encode('Write-Output simulated-staging-step')}",
                     label=(A, "4_execution"))
        self.conn(self.at(15, 10), self.ip["DB-01"], EXFIL_IP, 443, 2.1e9, 6.0e5, 1500,
                  label=(A, "5_exfiltration"))

    def attack_brute_force(self):
        """An outside address hammers one account on the web server. It fails."""
        for k in range(60):
            self.logon(self.at(3, 10) + timedelta(seconds=k * 8), "administrator", "WEB-01",
                       src_ip=BRUTE_FORCE_IP, ok=False, logon_type=10,
                       label=("external_brute_force", "1_brute_force"))

    # ----------------------------------------------------------------- output
    def write(self, data_dir: Path):
        raw = data_dir / "raw"
        raw.mkdir(parents=True, exist_ok=True)
        # Real collectors do not deliver events in order, so shuffle each file.
        for rows in (self.auth, self.net, self.proc):
            self.rng.shuffle(rows)
        with open(raw / "auth_windows.jsonl", "w") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in self.auth)
        with open(raw / "endpoint_sysmon.jsonl", "w") as fh:
            fh.writelines(json.dumps(r) + "\n" for r in self.proc)
        with open(raw / "network_zeek.csv", "w", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(self.net[0]))
            writer.writeheader()
            writer.writerows(self.net)
        with open(data_dir / "assets.csv", "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["hostname", "ip", "role", "owner"])
            for name, ip, role in SERVERS:
                writer.writerow([name, ip, role, ""])
            for (name, ip), user in zip(self.workstations, self.users):
                writer.writerow([name, ip, "workstation", user])
        with open(data_dir / "baseline_access.csv", "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["user", "hostname"])
            for user in sorted(self.baseline):
                for host in sorted(self.baseline[user]):
                    writer.writerow([user, host])
        (data_dir / "ground_truth.json").write_text(json.dumps(self.truth, indent=1))


def generate(data_dir: str | Path = "data", seed: int = 7) -> Path:
    data_dir = Path(data_dir)
    sim = Simulator(seed)
    sim.background()
    sim.benign_lookalikes()
    sim.attack_brute_force()
    sim.attack_account_takeover()
    sim.write(data_dir)
    return data_dir


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data-dir", default="data")
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    out = generate(args.data_dir, args.seed)
    print(f"Wrote synthetic logs to {out}/")
