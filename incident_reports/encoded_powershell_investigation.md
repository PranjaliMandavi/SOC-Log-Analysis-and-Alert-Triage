# Incident Investigation Report — Encoded PowerShell Execution

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-INC-003 |
| Investigation date | 02 December 2026 |
| Severity | Medium |
| Host | DESKTOP-RD55LBC |
| Data source | Sysmon |
| Event ID | 1 — Process Creation |
| SIEM | Splunk Enterprise |
| MITRE ATT&CK | T1059.001 — PowerShell |
| Status | Closed — Authorized Lab Activity |

## 2. Detection Objective

Identify PowerShell processes executing encoded commands, a technique that may be used by attackers to conceal malicious instructions and complicate security analysis.

## 3. Detection Query

```spl
index=sysmon
| rex "<EventID[^>]*>(?<EventID>\d+)</EventID>"
| where EventID=1
| rex "<Data Name='Image'>(?<process_image>[^<]*)</Data>"
| rex "<Data Name='CommandLine'>(?<command_line>[^<]*)</Data>"
| rex "<Data Name='ParentImage'>(?<parent_image>[^<]*)</Data>"
| rex "<Data Name='User'>(?<user>[^<]*)</Data>"
| where like(lower(process_image),"%powershell.exe")
| where like(lower(command_line),"%-encodedcommand%")
| eval severity="Medium"
| eval mitre_id="T1059.001"
| table _time host user process_image command_line parent_image severity mitre_id
```

## 4. Observed Evidence

| Evidence | Result |
|---|---|
| Matching events | 1 |
| Timestamp displayed in Splunk | 02 December 2026, 12:37:57.722 |
| Process | powershell.exe |
| Command-line argument | -EncodedCommand |
| Additional argument | -NoProfile |
| Detection query validation | Successful |
| Activity | Controlled laboratory simulation |

## 5. Security Analysis

Encoded PowerShell commands may be associated with malicious script execution, payload delivery or command obfuscation. However, encoding alone does not establish malicious intent.

The observed event was generated during authorized laboratory testing.

## 6. False-Positive Considerations

Legitimate encoded PowerShell execution may originate from:

- System administration scripts
- Software deployment tools
- IT automation
- Authorized security testing

An analyst should examine the decoded command, parent process, executing user and associated network activity before determining malicious intent.

## 7. Incident Disposition

- Detection outcome: True positive for encoded PowerShell execution.
- Security disposition: Authorized benign activity.
- Malicious execution: Not established.
- Escalation: Not required for this controlled test.

## 8. Detection Limitations

The current detection identifies the full -EncodedCommand argument. Alternative argument abbreviations, PowerShell Core and other obfuscation techniques require additional detection logic.

## 9. Conclusion

The investigation demonstrated endpoint telemetry collection, process creation monitoring, command-line analysis, SPL-based detection engineering and MITRE ATT&CK mapping using Sysmon and Splunk Enterprise.
