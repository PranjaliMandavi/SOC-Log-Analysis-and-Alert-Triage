# MITRE ATT&CK Detection Coverage

## Detection Rules

| Rule ID | Detection Rule | Tactic | MITRE Technique | Data Source |
|---|---|---|---|---|
| LINUX-AUTH-001 | SSH Brute Force | Credential Access | T1110 | OpenSSH Logs |
| WIN-AUTH-001 | Windows Brute Force | Credential Access | T1110 | Windows Event ID 4625 |
| WIN-EXEC-001 | Encoded PowerShell Execution | Execution | T1059.001 | Sysmon Event ID 1 |

## Validation Results

- SSH authentication failures: 520 historical events.
- Windows failed authentication attempts: 19 events.
- Successful authentication for the test username: 0.
- Encoded PowerShell execution: 1 detected event.
- Windows brute-force alert: 9 registered triggers at the earlier verification point.

## Coverage Summary

- Detection rules: 3
- MITRE ATT&CK tactics mapped: 2
- Distinct techniques mapped: 2
- Detection queries validated: 3

## Limitations

- Encoded PowerShell execution is not inherently malicious.
- Repeated authentication failures require contextual investigation.
- Full MITRE ATT&CK coverage has not been implemented.
- Automated PowerShell alert triggering and alert throttling effectiveness require further validation.

## References

- https://attack.mitre.org/techniques/T1110/
- https://attack.mitre.org/techniques/T1059/001/
