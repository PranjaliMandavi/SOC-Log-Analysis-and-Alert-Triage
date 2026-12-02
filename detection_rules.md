# SOC Detection Rules

## Rule 01 — SSH Brute Force Detection

- **Data source:** Historical OpenSSH logs
- **Index:** main
- **Severity:** High
- **MITRE ATT&CK:** T1110 — Brute Force
- **Threshold:** 20 or more failed authentication attempts from the same source IP against the same host within a fixed five-minute window.

### SPL Query

```spl
index=main sourcetype=ssh_log "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| bin _time span=5m
| stats count as failed_attempts by _time src_ip host
| where failed_attempts>=20
| sort - failed_attempts
```

### Observed Results

- Total SSH events: 2,000
- Failed authentication events: 520
- Unique source IPs associated with failures: 23
- Highest failures from a single IP: 286
- Detection threshold matches: 6
- Unique source IPs exceeding the threshold: 4

### Validation Status

Detection query validated against historical logs. Scheduled alert configured, but live alert triggering was not demonstrated.

### Potential False Positives

- Misconfigured SSH clients
- Automated scripts using outdated credentials
- Repeated legitimate authentication failures

---

## Rule 02 — Windows Brute Force Detection

- **Data source:** Windows Security Event Logs
- **Index:** windows
- **Event ID:** 4625
- **Severity:** Medium
- **MITRE ATT&CK:** T1110 — Brute Force
- **Threshold:** Five or more failed authentication attempts targeting the same username on the same host within five minutes.

### SPL Query

```spl
index=windows
| rex "<EventID[^>]*>(?<EventID>\d+)</EventID>"
| where EventID=4625
| rex "<Data Name='TargetUserName'>(?<target_user>[^<]*)</Data>"
| stats count as failed_attempts by host target_user
| where failed_attempts>=5
| sort - failed_attempts
```

### Alert Configuration

| Parameter | Configuration |
|---|---|
| Alert type | Scheduled |
| Cron expression | */1 * * * * |
| Search window | Last 5 minutes |
| Trigger condition | Number of results greater than 0 |
| Trigger frequency | For each result |
| Throttling fields | host,target_user |
| Suppression period | 300 seconds |
| Alert retention | 24 hours |
| Severity | Medium |
| Action | Add to Triggered Alerts |

### Observed Results

- Target username: soc_test_user
- Failed authentication events: 19
- Successful test username logins: 0
- Retained triggered alerts: 9
- Logon type: 2 (Interactive)
- Failure sub-status: 0xC0000064 (Username does not exist)

### Validation Status

Detection and scheduled alert triggering successfully demonstrated through controlled authentication testing. Field-based throttling was configured; its effectiveness requires additional testing.

### Potential False Positives

- Incorrect usernames or passwords
- Misconfigured applications
- Outdated saved credentials
- Authorized security testing

### Analyst Response

1. Identify the affected host and username.
2. Investigate the authentication failure reason.
3. Examine the logon type and originating process.
4. Search for successful authentication events.
5. Determine whether the activity is authorized or suspicious.
6. Escalate confirmed malicious activity.

---

## Rule 03 — Encoded PowerShell Execution

- **Data source:** Microsoft Sysmon
- **Index:** sysmon
- **Event ID:** 1 (Process Creation)
- **Severity:** Medium
- **MITRE ATT&CK:** T1059.001 — PowerShell
- **Tactic:** Execution

### SPL Query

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

### Observed Results

- Encoded PowerShell executions detected: 1
- Detection source: Sysmon process creation telemetry
- Test environment: Windows endpoint
- Detection timestamp: 2026-12-02 12:37:57.722

### Validation Status

Detection query successfully identified a controlled encoded PowerShell execution. Scheduled alert triggering has not been independently verified.

### Potential False Positives

- Legitimate administrative scripts
- Software deployment tools
- IT automation
- Authorized security testing

### Analyst Response

1. Examine the PowerShell command line.
2. Decode the encoded command without executing it.
3. Investigate the parent process and executing user.
4. Correlate related network, file and process activity.
5. Determine whether the execution is malicious or legitimate.

### Detection Limitations

The rule detects the explicit `-EncodedCommand` parameter in `powershell.exe`. It does not cover every abbreviated parameter, alternative PowerShell executable or obfuscation technique.

---

## Detection Validation Summary

| Detection Rule | Query Validated | Alert Trigger Verified |
|---|---|---|
| SSH Brute Force | Yes | No |
| Windows Brute Force | Yes | Yes |
| Encoded PowerShell | Yes | Not verified |

All testing was performed using historical datasets or controlled activity within an authorized virtual lab environment.
