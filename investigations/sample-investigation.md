# Sample Investigation: Linux Authentication Activity

## 1. Investigation Overview

**Platform:** Splunk Enterprise  
**Host:** `Cyborg-15`  
**Log Source:** `/var/log/auth.log`  
**Index:** `linux_auth`  
**Sourcetype:** `linux_secure`  
**Account Investigated:** `adhyan`

The objective was to investigate authentication failures, identify repeated failure patterns, and examine successful Linux session activity using Splunk.

## 2. Findings

### Finding 1: Sudo Authentication Failures

Splunk identified a sudo authentication failure event containing:

- **Username:** `adhyan`
- **Failed attempts:** 3
- **Target user:** `root`
- **Command context:** `validate`

The event was generated during controlled testing on the local machine.

**Interpretation:** This confirms that Splunk successfully collected and identified sudo authentication failure activity. It does not establish malicious activity or an external attack.

### Finding 2: Repeated Authentication Failures

A rolling five-minute SPL detection query identified three matching authentication failure events associated with:

- **Host:** `Cyborg-15`
- **Username:** `adhyan`

The events included messages from different PAM components.

**Interpretation:** Multiple components can record activity associated with the same authentication interaction. Therefore, matching event counts should not automatically be treated as independent login attempts.

### Finding 3: Successful PAM Sessions

A search for `Session Opened for user adhyan` returned **38 events**.

The results included:
- `systemd-user` session openings.
- `sddm-helper` session openings.

Several events appeared in pairs with nearly identical timestamps, reflecting logging by different PAM components.

**Interpretation:** These events demonstrate successful local PAM session activity. They should not be classified as successful SSH logins.

## 3. Detection Query: Repeated Authentication Failures

```spl
index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| rex "user \((?<username>[^\)]+)\)"
| rex "logname=(?<username2>[^\s]+)"
| rex "user=(?<username3>[^\s]+)"
| eval username=coalesce(username,username2,username3)
| where isnotnull(username)
| sort 0 _time
| streamstats time_window=5m count AS rolling_failures by host username
| where rolling_failures >= 3
| table _time host username rolling_failures _raw
```

**Detection purpose:** Identify three or more matching authentication failure events for the same username and host within a rolling five-minute window.

## 4. Investigation Conclusion

The investigation demonstrated that Splunk can collect Linux authentication logs, identify authentication failures, detect repeated failure patterns, and display successful PAM session activity.

The observed sudo failures were generated during controlled local testing. The available evidence does not establish an external attack or system compromise.

## 5. Limitations

- The lab uses authentication logs from a single Linux host.
- PAM events may represent multiple records of the same authentication interaction.
- Successful PAM sessions do not necessarily indicate SSH authentication.
- Native automated alerting has not yet been configured.
- No confirmed external brute-force attack was demonstrated.

## 6. Skills Demonstrated

- Splunk Enterprise and SPL
- Linux authentication log analysis
- Authentication failure investigation
- Regex-based field extraction
- Time-window-based event detection
- Dashboard creation and security event interpretation
