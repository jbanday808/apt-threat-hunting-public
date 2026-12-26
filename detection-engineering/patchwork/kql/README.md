# Fine-tuned KQL threat hunting: QuasarRAT

[Back to walkthrough](../../../threat-hunt/patchwork/README.md) · [YARA detection](../README.md) · [Proactive threat hunt](../../../threat-hunt/patchwork/threat-hunt/README.md)

**What is KQL?** Kusto Query Language searches collected security records in Microsoft Defender. For example, an analyst can search a file's fingerprint and check whether a recorded event matches it.

**Scope:** Authorized Microsoft Defender environment, last seven days; the coverage query was limited to the VM, while targeted searches covered available authorized data. Actual device identifiers are redacted. The latest VM data displayed was from December 25. The lab occurred December 26 while isolated. A zero does not mean the file never ran.

## Intel explorer indicator

1. Navigate to **Threat intelligence → Intel explorer → Indicators → New**.
2. Choose Indicator, File (SHA-256), and enter `b6d48c125cbc7e307594d69991faeb8b8be83bf3c1ad47fe882fa6a55bee2850`.
3. Name: QuasarRAT – BraveBrowserSetup-BRV010.exe; indicator type: Malicious activity.
4. Execution describes the reported lab launch; Defender reported a possible persistence artifact. Command and Control is **unverified** and should not be included as a confirmed phase. Figure 36 shows a preliminary draft with that phase before the correction.
![Figure 35: Intel explorer draft: SHA-256 and preliminary MITRE phases.](../../../threat-hunt/patchwork/screenshots/35_quasarrat_ioc_and_kill_chain.png)

*Figure 35: Intel explorer draft: SHA-256 and preliminary MITRE phases.*

5. Source MalwareBazaar; draft valid December 26 to January 25; severity 4/5, confidence 90 for sample identity, TLP White (public hash; current terminology CLEAR). Do not include private evidence. Leave unrelated target reference blank.
![Figure 36: Draft validity, source, confidence, TLP and severity; C2 selection not verified.](../../../threat-hunt/patchwork/screenshots/36_quasarrat_ioc_metadata_and_severity.png)

*Figure 36: Draft validity, source, confidence, TLP and severity; C2 selection not verified.*

6. Review conflict status and select Add. The screenshot shows the form, not confirmation of a saved object. A Sentinel indicator does not itself enable Defender endpoint blocking.
![Figure 37: Indicator form reports no conflict; saved-object status not independently captured.](../../../threat-hunt/patchwork/screenshots/37_quasarrat_ioc_validation.png)

*Figure 37: Indicator form reports no conflict; saved-object status not independently captured.*


## Executed queries
Run in **Hunting → Advanced hunting** using a trusted computer. Keep isolated evidence systems offline. The queries below reproduce the executed searches with the hostname sanitized. No results were returned by all seven targeted searches.

### 1. Verify logging coverage

~~~kql
union withsource=LogType DeviceProcessEvents, DeviceFileEvents, DeviceEvents, DeviceRegistryEvents, DeviceNetworkEvents
| where Timestamp >= ago(7d)
| where DeviceName =~ "LAB-VM" or DeviceName startswith "LAB-VM."
| summarize Events=count(), LastSeen=max(Timestamp) by LogType
~~~

| Line | Explanation |
|---:|---|
| 1 | Combine five types of security records. |
| 2 | Review the last seven days. |
| 3 | Limit to the authorized VM; replace LAB-VM with the actual hostname. |
| 4 | Count records and find the latest timestamp per type. |

**Result:** 25,841 historical VM records across five tables; latest December 25, before the December 26 lab.

![Figure 38: Seven-day VM cloud coverage: five log types, 25,841 records, latest December 25.](../../../threat-hunt/patchwork/screenshots/38_defender_telemetry_coverage.png)

*Figure 38: Seven-day VM cloud coverage: five log types, 25,841 records, latest December 25.*

### 2. Exact SHA-256 file search

~~~kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where SHA256 == "b6d48c125cbc7e307594d69991faeb8b8be83bf3c1ad47fe882fa6a55bee2850"
~~~

| Line | Explanation |
|---:|---|
| 1 | Read file activity records. |
| 2 | Review the last seven days. |
| 3 | Find the exact verified SHA-256. |

**Result:** 0 matches.

![Figure 39: SHA-256 file search: zero matches.](../../../threat-hunt/patchwork/screenshots/39_quasarrat_sha256_hunt.png)

*Figure 39: SHA-256 file search: zero matches.*

### 3. Related process execution

~~~kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("BraveBrowserSetup-BRV010.exe", "BraveSetup.exe", "BraveUpdate.exe")
| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessFileName, SHA256
~~~

| Line | Explanation |
|---:|---|
| 1 | Read process-start records. |
| 2 | Review the last seven days. |
| 3 | Look for the three observed filenames, ignoring case. |
| 4 | Show time, computer, file location, parent process and hash. |

**Result:** 0 matches.

![Figure 40: Three related process filenames: zero matches.](../../../threat-hunt/patchwork/screenshots/40_quasarrat_process_execution_hunt.png)

*Figure 40: Three related process filenames: zero matches.*

### 4. Related file activity

~~~kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where FileName in~ ("BraveBrowserSetup-BRV010.exe", "BraveSetup.exe", "BraveUpdate.exe")
| project Timestamp, DeviceName, ActionType, FileName, FolderPath
~~~

| Line | Explanation |
|---:|---|
| 1 | Read file records. |
| 2 | Review the last seven days. |
| 3 | Search the three names. |
| 4 | Show when, where and what action occurred. |

**Result:** 0 matches.

![Figure 41: Related file events: zero matches.](../../../threat-hunt/patchwork/screenshots/41_quasarrat_related_file_activity.png)

*Figure 41: Related file events: zero matches.*

### 5. Scheduled-task evidence

~~~kql
DeviceEvents
| where Timestamp > ago(7d)
| where ActionType contains "ScheduledTask"
| where AdditionalFields contains "BraveUpdate"
~~~

| Line | Explanation |
|---:|---|
| 1 | Read endpoint security events. |
| 2 | Review the last seven days. |
| 3 | Look for scheduled-task event types. |
| 4 | Find the reported task name. |

**Result:** 0 matches.

![Figure 42: BraveUpdate scheduled-task search: zero matches.](../../../threat-hunt/patchwork/screenshots/42_quasarrat_scheduled_task_hunt.png)

*Figure 42: BraveUpdate scheduled-task search: zero matches.*

### 6. Registry persistence evidence

~~~kql
DeviceRegistryEvents
| where Timestamp > ago(7d)
| where RegistryKey contains "BraveUpdate" or RegistryValueData contains "BraveUpdate"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueData
~~~

| Line | Explanation |
|---:|---|
| 1 | Read Windows registry records. |
| 2 | Review the last seven days. |
| 3 | Search the task-related name in keys or stored values. |
| 4 | Display the event details for review. |

**Result:** 0 matches.

![Figure 43: BraveUpdate registry search: zero matches.](../../../threat-hunt/patchwork/screenshots/43_quasarrat_registry_persistence_hunt.png)

*Figure 43: BraveUpdate registry search: zero matches.*

### 7. Alert evidence

~~~kql
AlertEvidence
| where Timestamp > ago(7d)
| where FileName in~ ("BraveBrowserSetup-BRV010.exe", "BraveSetup.exe", "BraveUpdate.exe") or ThreatFamily contains "Quasar"
| project Timestamp, AlertId, DeviceName, FileName, ThreatFamily
~~~

| Line | Explanation |
|---:|---|
| 1 | Read entities associated with security alerts. |
| 2 | Review the last seven days. |
| 3 | Look for the known names or the Quasar family label. |
| 4 | Show alert ID, computer, file and family. |

**Result:** 0 matches.

![Figure 44: Alert evidence search: zero matches.](../../../threat-hunt/patchwork/screenshots/44_quasarrat_defender_alert_hunt.png)

*Figure 44: Alert evidence search: zero matches.*

### 8. Alternative SHA-1 file search

~~~kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where SHA1 =~ "ec7cc8f5e5a5da70909bdcab878dc396b27f4771"
~~~

| Line | Explanation |
|---:|---|
| 1 | Read file records. |
| 2 | Review the last seven days. |
| 3 | Find the published alternative fingerprint, ignoring case. |

**Result:** 0 matches.

![Figure 45: Published SHA-1 file search: zero matches.](../../../threat-hunt/patchwork/screenshots/45_quasarrat_sha1_hunt.png)

*Figure 45: Published SHA-1 file search: zero matches.*

## Coverage summary

| Log type | Records |
|---|---:|
| Process | 2,943 |
| Registry | 7,797 |
| File | 8,353 |
| Network | 2,860 |
| Device security | 3,888 |
| **Total** | **25,841** |

**Finding:** All seven targeted searches returned zero rows. The historical coverage stopped before the lab; SHA-256 can also be missing in Defender records. **Outcome: INCONCLUSIVE.** Local Noriben and Antivirus evidence is not disproved.

**Why it matters:** An analyst first checks if security records exist for the event period, then looks for indicators, corroborates matches and records missing coverage.

[Microsoft Advanced Hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables) · [File events](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) · [Alert evidence](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertevidence-table)
