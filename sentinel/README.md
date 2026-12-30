# Microsoft Sentinel, Entra ID, and Defender Scenario Pack

Lab simulation by Rashidah Carr, CISSP. This pack extends the
`security_data_correlation` repository with identity and endpoint scenarios
built to the documented Microsoft Sentinel, Microsoft Entra ID, and Microsoft
Defender for Endpoint schemas.

This is not a live tenant and it contains no client, employer, or production
data. Every user, device, address, and event is synthetic. IP addresses use
the documentation ranges reserved by RFC 5737, and the organization domain is
`example-agency.gov`, a fictional public-sector agency. The value of the pack
is the detection logic, the correlation design, and the analyst-ready output,
all of which a reviewer can read, run, and challenge.

## Scenario

An attacker password-sprays a fictional agency user, succeeds after repeated
failures from an unfamiliar network, passes a risky sign-in, and within the
hour the same user's workstation runs an encoded PowerShell command that
Defender for Endpoint flags. Each signal alone is medium severity. Correlated
on the user inside a 90 minute window, they form one high severity incident
with a clear account-takeover narrative.

A second, benign user signs in normally from a known network with no endpoint
alerts. That user produces no incident, which is the control case: the rules
are tuned to fire on the attack pattern, not on ordinary work.

## What is in the pack

| Path | Contents |
| --- | --- |
| `kql/01_entra_failure_burst_then_success.kql` | Entra ID sign-in rule: failure burst followed by success |
| `kql/02_entra_high_risk_signin.kql` | Entra ID Identity Protection high risk sign-in rule |
| `kql/03_entra_mfa_fatigue.kql` | Repeated MFA failures against one user |
| `kql/04_defender_encoded_powershell.kql` | Defender for Endpoint encoded PowerShell process rule |
| `kql/05_correlated_identity_endpoint_incident.kql` | Cross-source correlation into one incident record |
| `src/generate_sample_data.py` | Deterministic generator for the synthetic logs |
| `src/correlate_incidents.py` | Python mirror of the KQL logic, so the scenario runs without a tenant |
| `data/signin_logs_sample.jsonl` | Synthetic Entra ID sign-in records, SigninLogs shaped |
| `data/defender_alerts_sample.jsonl` | Synthetic Defender alert records, AlertInfo shaped |
| `results/incident_example.json` | Correlated incident output from the sample data |
| `tests/test_correlate_incidents.py` | Tests for the correlation logic and the control case |

## Detection map

| Rule | Source table | MITRE ATT&CK | Severity |
| --- | --- | --- | --- |
| Failure burst then success | SigninLogs | T1110 Brute Force, T1078 Valid Accounts | High |
| High risk sign-in | SigninLogs | T1078 Valid Accounts | High |
| MFA fatigue | SigninLogs | T1621 Multi-Factor Authentication Request Generation | Medium |
| Encoded PowerShell | DeviceProcessEvents | T1059.001 PowerShell | Medium |
| Correlated incident | SigninLogs joined to AlertInfo and AlertEvidence | T1078, T1059.001 | High |

## Run it without a tenant

```bash
python src/generate_sample_data.py
python src/correlate_incidents.py
python -m pytest tests/ -q
```

The generator is deterministic, so the sample data and the incident output are
identical on every run. The Python correlator mirrors the thresholds and the
90 minute correlation window in the KQL, which lets a reviewer verify the
logic even without Sentinel access. In a real workspace, the KQL rules run as
scheduled analytic rules and the correlation rule creates the incident.

## Design choices and limits

Thresholds are deliberately simple and stated in each query: five or more
failures in 30 minutes before a success, three or more MFA failures in
15 minutes, and a 90 minute identity-to-endpoint correlation window. In
production these would be tuned per tenant against baseline sign-in volume,
and the impossible-travel and token-replay detections would come from Entra ID
Identity Protection rather than hand-written KQL.

Known limits, stated plainly. The data is synthetic and single-scenario, so
nothing here measures detection coverage or false positive rate. The KQL has
not been run against a live Sentinel workspace, so table and column names
follow Microsoft documentation and should be validated in the target tenant
before deployment. Severity scoring is heuristic. A production version would
add watchlist-based VIP and service-account handling, suppression for known
administrative tooling, entity mapping for the incident graph, and an
automation rule to enrich the incident and notify the on-call analyst with a
human decision point before any account action is taken.
