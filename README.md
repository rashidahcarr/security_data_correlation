# Security Data Correlation

Takes authentication, network, and endpoint logs that arrive in three different formats, normalizes them into one schema, raises alerts with simple detection rules, and then groups related alerts by user, host, and time window into scored incidents.

The question it answers: **can a pile of separate alerts be turned automatically into a short, ranked list of incidents an analyst can act on, with the real attack at the top?**

This is the second project in a series. The first, [security_anomaly_detection](https://github.com/rashidahcarr/security_anomaly_detection), found that account-access attacks are invisible when each connection is judged alone. One failed login means nothing. Twenty-five from one machine, followed by a success, a jump to a database server, and a large upload, means a great deal. Seeing that requires joining evidence across sources, which is what this project does.

## About the data

**The logs are synthetic.** `simulate.py` generates one day of activity for a fictional 40-person company: about 2,200 events across three sources, with two planted attacks and an answer key. Every name, host, and address is made up, and external addresses use ranges reserved for documentation.

Synthetic data was a deliberate choice. Public datasets with user and host identity across authentication, network, and endpoint sources, plus a reliable answer key, are rare and very large. A simulator gives exact ground truth, so the correlation can be graded precisely. The trade-off is covered under Limits.

The simulator includes benign activity that looks suspicious, so the pipeline has something to get wrong:

- a user who forgot their password (six failures, then a success)
- IT automation that runs an encoded PowerShell command
- a large upload to sanctioned cloud storage
- a nightly backup moving 40 GB between servers

The raw logs carry no labels. Only `data/ground_truth.json` knows which records belong to an attack.

Microsoft Sentinel, Entra ID, and Defender scenarios live in sentinel/, with KQL analytic rules, synthetic SigninLogs and Defender data, and a Python mirror of the correlation logic.

## How it works

1. **Normalize** (`src/correlate/normalize.py`). The three sources disagree on timestamp format, on how a user is written (`CORP\ana.abbott` or `ana.abbott`), and on whether a machine is a name, a lowercase name, a full domain name, or just an address. Everything is mapped to one schema, with a host inventory used to turn addresses into names.
2. **Detect** (`src/correlate/detect.py`). Seven simple rules raise alerts, each tagged with a MITRE ATT&CK tactic and technique: password spraying, brute force, a success right after failures, first-time access to a host, encoded PowerShell, account discovery commands, and large uploads to external addresses.
3. **Correlate** (`src/correlate/correlate.py`). Two alerts are linked if they share a user or host and fall within the correlation window (90 minutes by default). Links chain, so a spray on a workstation and an upload from a database server an hour later end up in one incident if the steps between connect them. Domain controllers are excluded as link points because nearly everything touches them.
4. **Score.** An incident's score starts from the severity of its alerts, then grows with the number of distinct attack stages and distinct log sources involved. One loud alert is weak evidence. Several kinds of suspicious behaviour seen by different sensors and tied to one account is strong evidence.
5. **Grade** (`src/correlate/evaluate.py`). Against the answer key: how many attack stages were detected, whether the attack's alerts landed in one incident (completeness), whether that incident is free of unrelated alerts (purity), and where it ranked.

## Run it

```bash
pip install -r requirements.txt
python run.py
```

Outputs land in `results/`:

| File | What it holds |
|---|---|
| `summary.md` | Scorecard: counts, attack grading, window sensitivity |
| `incidents.md` | Analyst-readable incidents with timelines, highest score first |
| `incidents.json` | The same incidents, machine readable. Input for the triage project |
| `alerts.csv` | Every alert raised |
| `normalized_events.csv` | All events in the common schema |
| `metrics.json` | The scorecard numbers |

Useful options:

```bash
python run.py --window 30                      # tighter correlation window, in minutes
python simulate.py --seed 11 --data-dir data2  # generate a different day
python run.py --data-dir data2 --out results2
```

## Results

Numbers from the committed run. Full tables are in [`results/summary.md`](results/summary.md) and the incidents themselves in [`results/incidents.md`](results/incidents.md).

| Step | Count |
|---|---|
| Raw events normalized | 2,219 from 3 sources |
| Alerts raised | 14 (10 from the planted attacks, 4 from benign activity) |
| Incidents after correlation | 5 |

| Planted attack | Stages detected | Rank | Priority | Completeness | Purity |
|---|---|---|---|---|---|
| Account takeover (spray, compromise, lateral movement, execution, exfiltration) | 5 of 5 | 1 | Critical | 100% | 100% |
| External brute force (failed) | 1 of 1 | 3 | Low | 100% | 100% |

The top incident, as written to `incidents.md`:

| Time | Rule | What happened |
|---|---|---|
| 14:02 | password_spray | 25 failed logons against 25 accounts from WS-018 |
| 14:11 | success_after_failures | gus.gray logged on from WS-018 right after a burst of failed logons there |
| 14:11 | new_host_access | gus.gray logged on to DC-01 from WS-018 for the first time |
| 14:27 | new_host_access | gus.gray logged on to APP-01 from WS-018 for the first time |
| 14:34 | new_host_access | gus.gray logged on to DB-01 from WS-018 for the first time |
| 14:45 | account_discovery | whoami /all on DB-01 |
| 14:46 | account_discovery | net group "Domain Admins" /domain on DB-01 |
| 14:48 | encoded_powershell | Encoded PowerShell command on DB-01 |
| 15:10 | large_external_upload | 2.1 GB sent from DB-01 to an external address |

### What the numbers say

- **Nine alerts became one story.** The account takeover touched three log sources and four machines over 68 minutes. Correlation joined all nine of its alerts into a single incident ranked first, with nothing unrelated mixed in.
- **Benign lookalikes were kept apart and ranked low.** The forgotten password, the IT automation, and the cloud upload each triggered a high-severity rule. None was merged into the attack, and the highest any of them scored was medium.
- **Ranking is not the same as being right.** The forgotten password (rank 2, medium) outranked a real brute-force attack from an external address (rank 3, low), because a success after failures scores higher than failures alone. That is a defensible ordering and also a reminder that a human still decides. Tuning those weights against real incident history is the obvious next step.
- **The correlation window is a real trade-off.** At 10 minutes the attack splits across four incidents and only a third of it is visible in any one. From 30 to 180 minutes it holds together cleanly. At 8 hours an unrelated alert on a shared server gets pulled in and purity drops to 90%.

## Tests

```bash
pytest
```

Fifteen tests cover name reconciliation, each detection rule's boundary, a quiet day with no alerts, link chaining, hub exclusion, scoring order, and an end-to-end check that the planted attack becomes the top incident.

## Limits worth knowing

- **Synthetic data flatters the result.** The simulator and the detection rules were written by the same person, so the attack is the kind the rules expect. Real logs are messier, larger, and full of activity nobody planned for. The 100% figures show the method works as designed, not how it would perform in production. Next step: run the same pipeline on a public attack-simulation dataset.
- **One day, one small company.** About 2,200 events. The pairwise linking step compares every alert with every other alert, which is fine for dozens of alerts and would need indexing by entity for thousands.
- **Rules are basic.** Seven rules with fixed thresholds. The first-time-access rule depends on a baseline file that a real deployment would have to build and keep current.
- **Scores are a heuristic.** The weights are reasoned, not learned. The third project in this series replaces the hand-built ranking with a model.

## Project layout

```
run.py                      the full pipeline, start here
simulate.py                 synthetic log generator with planted attacks
src/correlate/normalize.py  three log formats into one schema
src/correlate/detect.py     detection rules that raise alerts
src/correlate/correlate.py  link alerts into incidents and score them
src/correlate/evaluate.py   grade incidents against the answer key
data/                       generated logs, host inventory, baseline, answer key
tests/                      unit and end-to-end tests
```

## Part of a series

1. [Anomaly detection](https://github.com/rashidahcarr/security_anomaly_detection): an unsupervised model against a rule baseline
2. **Security data correlation** (this repository)
3. AI-assisted SOC triage: rank incidents with a model and produce an analyst summary and ticket-ready record
