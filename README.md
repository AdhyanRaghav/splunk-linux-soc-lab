# Splunk Linux SOC Home Lab

A hands-on Security Operations Center (SOC) home lab built using **Splunk Enterprise** to collect, monitor, analyze, and investigate Linux authentication events. This project focuses on identifying suspicious login activity, detecting repeated authentication failures, and developing practical SOC investigation skills using Search Processing Language (SPL).

## Overview

This project simulates a basic SOC monitoring environment using Linux authentication logs as a source of security telemetry.

The objective is to build a practical understanding of how security analysts use SIEM platforms to identify suspicious activity, investigate authentication-related events, and monitor potential security incidents.

The project currently covers two areas:

1. **Linux Authentication Monitoring** – Monitoring authentication failures, targeted accounts, and host-level activity.
2. **SSH Threat Detection & Investigation** – Analyzing SSH authentication failures, identifying source IPs, detecting brute-force patterns, and classifying detection events by severity.

## Objectives

- Collect and analyze Linux authentication logs.
- Monitor failed authentication attempts.
- Identify targeted user accounts.
- Detect repeated authentication failures.
- Analyze authentication activity over time.
- Investigate security events using raw logs and extracted fields.
- Identify suspicious SSH authentication patterns.
- Develop time-window-based brute-force detection logic.
- Classify detection events based on severity.
- Build visualizations for security monitoring and investigation.

## Tools & Technologies

| Tool | Purpose |
|---|---|
| Splunk Enterprise | SIEM platform and log analysis |
| Linux (Zorin OS) | Host environment and log source |
| Kali Linux | Controlled SSH authentication testing |
| SPL | Searching, filtering, and analyzing events |
| Linux Authentication Logs | Security event data |
| Dashboard Studio | Security monitoring and visualization |
| OpenSSH | SSH authentication service |

## Dashboards

### 1. Linux Authentication Monitoring

The **Linux Authentication Monitoring** dashboard provides an overview of authentication-related activity.

Dashboard panels:

- **Failed Logins** – Displays the number of identified authentication failure events.
- **Targeted Accounts** – Identifies distinct accounts appearing in analyzed authentication failures.
- **Repeated Account Failures** – Highlights accounts with multiple failure events.
- **Authentication Failure Timeline** – Visualizes authentication failure activity over time.
- **Failure Events by Username** – Shows the distribution of failure events across usernames.
- **Authentication Failures by Host** – Displays authentication failure activity by host.
- **Authentication Investigation Table** – Provides event-level information for further investigation.

### 2. SSH Threat Detection & Investigation

A dedicated dashboard built to monitor SSH authentication failures and investigate potential brute-force activity.

Dashboard panels:

- **Total Failed SSH Attempts** – Displays reconstructed SSH authentication failure attempts.
- **Unique SSH Source IPs** – Shows the number of distinct source IPs generating authentication failures.
- **Failed SSH Attempts by Source IP** – Compares failed SSH attempts across source IPs.
- **Distinct Usernames Targeted by Source IP** – Identifies how many distinct usernames are targeted by each source IP.
- **SSH Authentication Failure Timeline** – Visualizes SSH failure activity over time.
- **SSH Brute-Force Detection Events** – Displays events reaching the configured rolling failure threshold, with calculated failure counts and severity classifications.

## Dashboard Previews

Screenshots of both dashboards and their associated searches are available in the [`screenshots/`](screenshots/) directory.

## Detection & Analysis

The lab uses SPL queries to investigate Linux authentication activity and identify suspicious SSH authentication patterns.

### 1. Authentication Failure Monitoring

Searches authentication logs for common failure indicators.

```spl
index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| stats count
```

### 2. Identifying Targeted Accounts

Extracts usernames from authentication failure events and identifies distinct accounts.

```spl
index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| rex "user \((?<username>[^\)]+)\)"
| rex "logname=(?<username2>[^\s]+)"
| eval username=coalesce(username,username2)
| stats dc(username) AS targeted_accounts
```

### 3. Repeated Authentication Failures

Groups failure events by username and identifies accounts with multiple failure events.

```spl
index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| rex "user \((?<username>[^\)]+)\)"
| rex "logname=(?<username2>[^\s]+)"
| eval username=coalesce(username,username2)
| stats count by username
| where count >= 2
| stats count AS accounts_with_repeated_failures
```

### 4. SSH Source IP Analysis

Extracts the source IP and username from SSH authentication failure events, then calculates the number of reconstructed failed attempts per source IP.

```spl
index="linux_auth" "Failed password"
| rex "Failed password for (?<username>\S+)"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| rex "message repeated (?<repetitions>\d+)"
| eval actual_failure=if(isnull(repetitions),1,repetitions)
| stats sum(actual_failure) AS actual_failed_attempts BY src_ip
```

### 5. Identifying Distinct Targeted Usernames

Identifies how many unique usernames each source IP has attempted to authenticate as.

```spl
index="linux_auth" "Failed password"
| rex "Failed password for (?<username>\S+)"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats dc(username) AS unique_usernames BY src_ip
```

### 6. Rolling One-Minute SSH Brute-Force Detection

Detects repeated SSH authentication failures within a rolling one-minute window for each source IP and username combination.

```spl
index="linux_auth" "Failed password"
| rex "Failed password for (?<username>\S+)"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| rex "message repeated (?<repetitions>\d+)"
| eval actual_failure=if(isnull(repetitions),1,repetitions)
| sort 0 _time
| streamstats time_window=1m sum(actual_failure) AS rolling_failures BY src_ip username
| where rolling_failures>=3
| eval severity=case(rolling_failures<=3,"Low",rolling_failures<=6,"Mid",rolling_failures>=7,"High")
| table _time src_ip username actual_failure rolling_failures severity
```

**Detection logic:**

- `rex` extracts the username, source IP, and repeated-message count.
- `eval` reconstructs the number of actual failed attempts represented by each log event.
- `sort` orders events chronologically.
- `streamstats` calculates the rolling one-minute failure count for each source IP and username.
- `where` filters events once the rolling failure count reaches three.
- `case` assigns severity based on the rolling failure count.

**Severity classification:**

| Rolling failures | Severity |
|---|---|
| 1–3 | Low |
| 4–6 | Mid |
| 7 or more | High |

These thresholds are experimental lab settings and can be tuned as detection requirements evolve.

### 7. Raw SSH Event Investigation

The original log messages are retained for event-level investigation.

```spl
index="linux_auth" "Failed password"
| rex "Failed password for (?<username>\S+)"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| rex "message repeated (?<repetitions>\d+)"
| eval actual_failure=if(isnull(repetitions),1,repetitions)
| table _time host src_ip username actual_failure repetitions _raw
| sort 0 - _time
```

This search provides the original `_raw` event alongside the extracted fields, allowing the analyst to examine the underlying log evidence.

> **Important:** Linux logging may compress repeated messages into a single log entry. Consequently, raw indexed event counts may differ from the number of actual authentication attempts. The SSH detection logic accounts for the repeated-message format observed during testing. Event counts should always be interpreted in the context of the underlying logs.

## Investigation Workflow

The investigation workflow follows a basic SOC analysis process:

1. **Monitor** – Observe authentication activity through Splunk dashboards.
2. **Identify** – Look for abnormal failure patterns, source IPs, and repeatedly targeted accounts.
3. **Analyze** – Review usernames, hosts, timestamps, authentication services, and extracted fields.
4. **Detect** – Apply time-window-based detection logic to identify repeated SSH authentication failures.
5. **Investigate** – Review original log events and correlate related authentication activity.
6. **Document** – Record findings, detection logic, and relevant evidence.

## Skills Demonstrated

- SIEM fundamentals
- Splunk Enterprise
- SPL (Search Processing Language)
- Linux authentication log analysis
- SSH authentication monitoring
- Log ingestion and field extraction
- Regular expressions using `rex`
- Event aggregation using `stats` and `eventstats`
- Time-based detection using `streamstats`
- Detection logic development
- Severity classification
- Source IP and targeted-account analysis
- Security dashboards and data visualization
- Event-level investigation using raw logs
- SOC investigation workflow

## Project Status

**Current phase:** Linux authentication monitoring and SSH threat detection implemented.

### Implemented

- Linux authentication log ingestion into Splunk.
- Authentication failure searches.
- Username identification and targeted-account analysis.
- Repeated authentication failure analysis.
- Time-based authentication monitoring.
- Host-based monitoring.
- Linux authentication investigation dashboard.
- SSH authentication failure monitoring.
- SSH source IP extraction and analysis.
- Reconstruction of actual failures from repeated-message log entries.
- Actual failed-attempt aggregation by source IP.
- Distinct username analysis by source IP.
- Rolling one-minute SSH failure detection.
- Low, Mid, and High severity classification.
- Dedicated SSH threat detection dashboard.
- Raw SSH event investigation.

### Planned Improvements

- Refine authentication event classification.
- Test detection logic with multiple source IPs and target accounts.
- Tune detection thresholds and reduce false positives.
- Implement and validate automated Splunk alerts.
- Expand monitoring to additional Linux security events.
- Develop additional investigation case studies.
- Expand detection coverage with more SOC use cases.

## Disclaimer

This project is intended for educational purposes and is conducted within a controlled home lab environment. SSH authentication testing was performed against systems under my control.

The detection logic is experimental and should not be considered a production-ready security monitoring solution. Severity thresholds are configurable and require further validation before real-world deployment.

---

**Author:** Adhyan Raghav  
**Domain:** Cybersecurity | Security Operations | SIEM
