# SOC-Log-Analysis-and-Alert-Triage

# Detection Rule 001 — SSH Brute Force

| Parameter | Details |
|---|---|
| Rule ID | DET-001 |
| Rule name | SSH Brute Force Detection |
| SIEM | Splunk Enterprise |
| Data source | OpenSSH authentication logs |
| MITRE tactic | Credential Access |
| Technique | T1110 — Brute Force |
| Sub-technique | T1110.001 — Password Guessing |
| Detection threshold | 20 failed attempts per five-minute window, per source IP and target host |
| Alert severity | High (provisional) |
| Historical detection matches | 6 |
| Distinct flagged source IPs | 4 |
| Historical testing | Completed |
| Live alert validation | Pending |

## Detection limitations

- Fixed time windows may miss attempts that cross window boundaries.
- Low-frequency password guessing may remain undetected.
- Legitimate authentication failures may generate false positives.
- Detection does not establish successful system compromise.

## Reference

https://attack.mitre.org/techniques/T1110/001/
