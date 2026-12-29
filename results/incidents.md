# Incidents

Top 5 of 5, highest score first.

## INC-001: CRITICAL (score 105.0)

- **When:** 2026-03-03 14:02 to 15:10 UTC
- **Users:** gus.gray
- **Hosts:** APP-01, DB-01, DC-01, WS-018
- **Log sources:** auth, endpoint, network
- **ATT&CK tactics, in order seen:** Credential Access > Initial Access > Lateral Movement > Discovery > Execution > Exfiltration
- **Techniques:** T1021, T1048, T1059.001, T1078, T1087, T1110.003

| Time | Alert | Rule | Severity | What happened |
|---|---|---|---|---|
| 14:02:00 | A006 | password_spray | 3 | 25 failed logons against 25 accounts from WS-018 |
| 14:11:00 | A007 | success_after_failures | 3 | gus.gray logged on from WS-018 right after a burst of failed logons there |
| 14:11:00 | A008 | new_host_access | 2 | gus.gray logged on to DC-01 from WS-018 for the first time |
| 14:27:00 | A009 | new_host_access | 2 | gus.gray logged on to APP-01 from WS-018 for the first time |
| 14:34:00 | A010 | new_host_access | 2 | gus.gray logged on to DB-01 from WS-018 for the first time |
| 14:45:00 | A011 | account_discovery | 1 | Account discovery command by gus.gray on DB-01: whoami /all |
| 14:46:00 | A012 | account_discovery | 1 | Account discovery command by gus.gray on DB-01: net group "Domain Admins" /domain |
| 14:48:00 | A013 | encoded_powershell | 3 | Encoded PowerShell command run by gus.gray on DB-01 |
| 15:10:00 | A014 | large_external_upload | 3 | 2.1 GB sent from DB-01 to external address 203.0.113.50 |

## INC-002: MEDIUM (score 7.5)

- **When:** 2026-03-03 09:05 to 09:07 UTC
- **Users:** max.cruz
- **Hosts:** WS-013
- **Log sources:** auth
- **ATT&CK tactics, in order seen:** Credential Access > Initial Access
- **Techniques:** T1078, T1110.001

| Time | Alert | Rule | Severity | What happened |
|---|---|---|---|---|
| 09:05:00 | A002 | brute_force | 2 | 6 failed logons for max.cruz from WS-013 |
| 09:07:00 | A003 | success_after_failures | 3 | max.cruz logged on from WS-013 right after a burst of failed logons there |

## INC-003: LOW (score 3.0)

- **When:** 2026-03-03 03:10 to 03:17 UTC
- **Users:** administrator
- **Hosts:** 198.51.100.23
- **Log sources:** auth
- **ATT&CK tactics, in order seen:** Credential Access
- **Techniques:** T1110.001

| Time | Alert | Rule | Severity | What happened |
|---|---|---|---|---|
| 03:10:00 | A001 | brute_force | 3 | 60 failed logons for administrator from 198.51.100.23 (external address) |

## INC-004: LOW (score 3.0)

- **When:** 2026-03-03 10:30 to 10:30 UTC
- **Users:** ben.bose
- **Hosts:** APP-01
- **Log sources:** endpoint
- **ATT&CK tactics, in order seen:** Execution
- **Techniques:** T1059.001

| Time | Alert | Rule | Severity | What happened |
|---|---|---|---|---|
| 10:30:40 | A004 | encoded_powershell | 3 | Encoded PowerShell command run by ben.bose on APP-01 |

## INC-005: LOW (score 3.0)

- **When:** 2026-03-03 11:15 to 11:15 UTC
- **Users:** none identified
- **Hosts:** WS-021
- **Log sources:** network
- **ATT&CK tactics, in order seen:** Exfiltration
- **Techniques:** T1048

| Time | Alert | Rule | Severity | What happened |
|---|---|---|---|---|
| 11:15:00 | A005 | large_external_upload | 3 | 0.8 GB sent from WS-021 to external address 192.0.2.80 |
