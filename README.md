# SOC Log Analysis and Alert Triage

## Project Overview

A hands-on Security Operations Center (SOC) lab built using Splunk Enterprise to perform centralized log monitoring, detection engineering, authentication analysis, endpoint security monitoring and incident investigation.

The project combines historical Linux SSH logs with live Windows Security and Sysmon telemetry to simulate SOC analyst workflows.

## Tools and Technologies

- Splunk Enterprise
- Splunk Universal Forwarder
- Windows 10
- Ubuntu Linux
- Microsoft Sysmon
- PowerShell
- Search Processing Language (SPL)
- Regular Expressions (Regex)
- MITRE ATT&CK Framework

## Lab Architecture

```text
Historical Linux SSH Logs
            |
            v
     Splunk Enterprise <----- TCP 9997 ----- Universal Forwarder
       (Ubuntu VM)                                  |
            |                              Windows Security Logs
            |                                   Sysmon Logs
            v
     Detection Rules
            |
            v
     Automated Alerts
            |
            v
   Alert Triage and Investigation
            |
            v
    SOC Monitoring Dashboard
```

## Detection Use Cases

| Detection | Data Source | MITRE ATT&CK |
|---|---|---|
| SSH Brute Force | Historical SSH logs | T1110 |
| Windows Brute Force | Windows Event ID 4625 | T1110 |
| Encoded PowerShell Execution | Sysmon Event ID 1 | T1059.001 |

## Key Findings

| Metric | Observed Result |
|---|---:|
| Historical SSH events analyzed | 2,000 |
| SSH authentication failures | 520 |
| Unique SSH failure source IPs | 23 |
| Highest failures from a single IP | 286 |
| Windows failed authentication events | 19 |
| Successful test account logins | 0 |
| Encoded PowerShell detections | 1 |
| Retained Windows brute-force alerts | 9 |
| SOC dashboard panels | 10 |

## Security Monitoring and Investigation

- Analyzed historical SSH authentication failures and identified suspicious source IPs.
- Integrated live Windows Security and Sysmon logs using Splunk Universal Forwarder.
- Developed custom SPL detection queries and regex-based field extraction.
- Configured scheduled alerts for repeated authentication failures.
- Configured alert throttling to reduce duplicate notifications.
- Investigated authentication failures using usernames, event IDs, process names, logon types and failure codes.
- Correlated failed and successful authentication events.
- Detected encoded PowerShell execution using Sysmon process creation telemetry.
- Mapped detection use cases to MITRE ATT&CK techniques.

## SOC Dashboard

Developed a 10-panel monitoring dashboard covering:

- Historical SSH authentication failures
- Windows failed logins
- Successful test account logins
- Encoded PowerShell activity
- Top SSH failure sources
- Windows authentication failure timeline
- Sysmon event distribution
- Retained triggered alerts
- Windows authentication investigation
- Encoded PowerShell investigation

[View SOC Monitoring Dashboard PDF](soc_security_monitoring_dashboard-2026-12-02.pdf)

## Investigation Findings

Windows authentication testing generated 19 failed login events targeting `soc_test_user`. The observed sub-status code `0xC0000064` indicated a nonexistent username. No successful authentication was observed for the test username during the investigation window.

Encoded PowerShell execution was detected through Sysmon Event ID 1 during controlled testing.

## Skills Demonstrated

- SIEM monitoring
- Detection engineering
- Security log analysis
- SOC alert triage
- Endpoint security monitoring
- Authentication investigation
- Alert tuning
- MITRE ATT&CK mapping
- Security incident documentation
- Dashboard development

## Limitations

- The environment is a controlled security lab, not a production SOC.
- Historical SSH activity was analyzed using an existing dataset.
- Windows authentication failures and encoded PowerShell activity were simulated.
- Nine retained alerts do not represent nine independent attacks.
- Alert throttling effectiveness requires further validation.
- Encoded PowerShell execution alone does not establish malicious intent.

## Disclaimer

This project was developed for educational purposes and authorized security testing in a controlled virtual lab environment.

