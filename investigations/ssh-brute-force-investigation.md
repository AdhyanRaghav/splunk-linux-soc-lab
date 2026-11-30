# SSH Brute-Force Detection and Investigation

## 1. Objective

Detect repeated SSH authentication failures originating from a source IP and identify potentially suspicious login activity.

## 2. Lab Environment

- SIEM: Splunk Enterprise
- Log Source: Linux authentication logs
- Target Host: Zorin OS (`Cyborg-15`)
- Testing Machine: Kali Linux
- SSH Source IP: `192.168.31.109`
- Target Account: `adhyan`

## 3. Attack Simulation

Controlled SSH authentication testing was performed from the Kali Linux VM against the Zorin host.

Incorrect passwords were deliberately entered to generate failed SSH authentication events.

## 4. Detection Logic

The SPL detection uses:

- `rex` for field extraction.
- `eval` to reconstruct actual failed attempts from repeated-message log entries.
- `sort` to order events chronologically.
- `streamstats` with a one-minute time window to calculate rolling failure counts.
- `where` to identify events reaching the configured threshold.
- `case` to assign Low, Mid and High severity classifications.

## 5. Findings

- SSH authentication failures were successfully ingested into Splunk.
- Source IP and targeted username were extracted.
- Repeated-message compression in the Linux logs was accounted for.
- Rolling one-minute failure counts were calculated.
- Detection results were classified into Low, Mid and High severity.
- Original log events were retained for investigation.

## 6. Investigation Evidence

See:
- `screenshots/SSH Detection/Screenshot_20261201_031830.png`
- `../screenshots/ssh-detection-search.png`

## 7. Limitations

- Testing was conducted in a controlled home lab.
- Only a limited number of source IPs and target accounts have been tested.
- Severity thresholds are experimental and require further tuning.
- This implementation currently demonstrates detection searches, not automated response or configured Splunk alerting.

## 8. Conclusion

The lab demonstrates an end-to-end SSH authentication monitoring and brute-force detection workflow using Splunk Enterprise and Linux authentication logs.
