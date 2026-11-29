# Splunk Linux Authentication Queries
# Index: linux_auth
# Sourcetype: linux_secure

# ==========================================
# 1. Authentication Failure Monitoring
# Purpose: Count authentication failure events
# ==========================================

index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| stats count AS total_failure_events


# ==========================================
# 2. Identifying Targeted Accounts
# Purpose: Extract usernames and count distinct accounts
# ==========================================

index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| rex "user \((?<username>[^\)]+)\)"
| rex "logname=(?<username2>[^\s]+)"
| eval username=coalesce(username, username2)
| stats dc(username) AS targeted_accounts


# ==========================================
# 3. Repeated Authentication Failure Detection
# Purpose: Identify accounts with multiple failure events
# ==========================================

index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| rex "user \((?<username>[^\)]+)\)"
| rex "logname=(?<username2>[^\s]+)"
| eval username=coalesce(username, username2)
| stats count AS failure_events BY username
| where failure_events >= 2
| sort - failure_events


# ==========================================
# 4. Rolling Five-Minute Failure Detection
# Purpose: Identify 3 or more matching events within 5 minutes
# ==========================================

index="linux_auth" ("authentication failure" OR "password check failed" OR "Failed password")
| rex "user \((?<username>[^\)]+)\)"
| rex "logname=(?<username2>[^\s]+)"
| rex "user=(?<username3>[^\s]+)"
| eval username=coalesce(username, username2, username3)
| where isnotnull(username)
| sort 0 _time
| streamstats time_window=5m count AS rolling_failures BY host username
| where rolling_failures >= 3
| table _time host username rolling_failures _raw
| sort - _time


# ==========================================
# 5. Successful PAM Session Investigation
# Purpose: Find successful session openings for adhyan
# Note: PAM sessions are not necessarily SSH logins
# ==========================================

index="linux_auth" "Session Opened for user adhyan"
| table _time host source sourcetype _raw
| sort - _time


# ==========================================
# 6. Sudo Authentication Failure Investigation
# Purpose: Extract username and failed attempt count
# ==========================================

index="linux_auth" "incorrect password attempts"
| rex ":\s+(?<username>\w+)\s*:\s*(?<failed_attempts>\d+)\s+incorrect password attempts"
| table _time host username failed_attempts _raw
| sort - _time
