# Incident Investigation Report — Windows Brute Force Detection

## 1. Incident Overview

| Parameter | Details |
|---|---|
| Incident ID | SOC-INC-002 |
| Investigation date | 02 December 2026 |
| Detection | Windows Brute Force Detection |
| Severity | Medium |
| Affected host | DESKTOP-RD55LBC |
| Target username | soc_test_user |
| Data source | Windows Security Event Logs |
| SIEM | Splunk Enterprise |
| MITRE ATT&CK | T1110 — Brute Force |
| Status | Closed — Authorized Lab Activity |

## 2. Detection Logic

The detection rule identifies five or more failed authentication attempts targeting the same username on the same host within five minutes.

The scheduled search executes every minute.

## 3. Investigation Findings

| Evidence | Observed Result |
|---|---|
| Failed authentication attempts | 19 |
| Successful test username logins | 0 |
| Retained triggered alerts | 9 |
| Windows Event ID | 4625 |
| Logon type | 2 — Interactive |
| Originating process | powershell.exe |
| Failure sub-status | 0xC0000064 |
| Failure interpretation | Specified username does not exist |

## 4. Investigation Methodology

1. Identified failed authentication events using Windows Event ID 4625.
2. Extracted the target username, hostname, logon type, process name and failure sub-status using SPL.
3. Reconstructed the authentication activity timeline.
4. Searched for Event ID 4624 to identify successful authentication attempts associated with the test username.
5. Examined Splunk scheduler logs to verify scheduled detection execution.
6. Verified retained triggered alerts through the Splunk REST endpoint.
7. Correlated the findings with authorized laboratory testing.

## 5. False-Positive Analysis

Repeated authentication failures may result from:

- Incorrect credentials
- Nonexistent usernames
- Misconfigured applications
- Automated administrative scripts
- Authorized security testing

The observed activity originated from controlled laboratory testing. The detection correctly identified repeated authentication failures, but the activity did not represent a confirmed malicious intrusion.

## 6. Alert Tuning

The initial detection generated repeated alerts because the five-minute search windows overlapped.

To reduce duplicate notifications, field-based throttling was configured using:

- Suppression fields: host, target_user
- Suppression duration: 300 seconds

Further testing is required to quantify the reduction in duplicate alerts.

## 7. Incident Disposition

- Detection outcome: True positive for repeated authentication failures.
- Security disposition: Authorized benign test activity.
- Successful authentication: Not observed for the test username during the investigated period.
- Account compromise: Not established.
- Escalation: Not required for this authorized simulation.

## 8. Recommended Response for a Production Environment

- Validate the activity with the affected user or system owner.
- Investigate the source IP address, if available.
- Correlate failed and successful authentication events.
- Review endpoint process activity.
- Apply account protection or containment measures when justified.
- Escalate confirmed malicious activity according to the incident response procedure.

## 9. Conclusion

The investigation demonstrated Windows authentication monitoring, SPL-based evidence extraction, scheduled alert validation, authentication correlation, false-positive analysis and alert tuning using Splunk Enterprise.
