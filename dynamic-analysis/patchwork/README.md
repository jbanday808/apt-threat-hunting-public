# Dynamic analysis and Windows forensic monitoring
[Back to walkthrough](../../threat-hunt/patchwork/README.md)

**What is dynamic analysis?** Reviewing what a program does while activity is occurring. For example, a monitoring tool can record when a process starts or accesses a file. This guide reviews existing recorded evidence; it does not reproduce the live launch.

**What is Sysmon?** System Monitor records Windows security-relevant activity, such as process starts. **What is Noriben?** A tool that uses Process Monitor to collect activity and produce summaries, allowing an analyst to compare recorded events.

## Step 7 – Review Windows monitoring

1. Verify isolation and logging in a trusted lab. These checks were performed before the recorded activity.
~~~powershell
Get-NetAdapter | Select-Object Name,Status,LinkSpeed
~~~
**Purpose:** Inspect network status. The external Ethernet adapter was not present.

~~~powershell
Get-Service -Name 'Sysmon*'
~~~
**Purpose:** Verify Sysmon64 was running.

![Figure 23: Windows external adapter absent; Sysmon64 running.](../../threat-hunt/patchwork/screenshots/23_windows_monitoring_readiness.png)

*Figure 23: Windows external adapter absent; Sysmon64 running.*

~~~powershell
Get-MpComputerStatus | Select AntivirusEnabled,RealTimeProtectionEnabled
~~~
**Purpose:** Check that antivirus and real-time protection are enabled.

~~~powershell
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Select LogName,IsEnabled,RecordCount
~~~
**Purpose:** Check retained logs. 136,505 records were retained.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; StartTime=(Get-Date).AddHours(-1)} -ErrorAction SilentlyContinue | Group-Object Id | Select Name,Count
~~~
**Purpose:** Review recent event types. IDs 1 (464), 5 (331), 255 (2) and 4 (2) were returned; recent ID 3/11 visibility was not established.

![Figure 24: Defender protections enabled; retained Sysmon records and recent event types.](../../threat-hunt/patchwork/screenshots/24_windows_security_logging_coverage.png)

*Figure 24: Defender protections enabled; retained Sysmon records and recent event types.*

2. Locate the existing Noriben installation.
~~~powershell
Set-Location 'C:\Tools\Noriben\Noriben-main\Noriben-main'
~~~
**Purpose:** Open the existing tool folder.

~~~powershell
python .\Noriben.py --help
~~~
**Purpose:** Verify available options; version 2.0.4.

![Figure 25: Noriben v2.0.4 found and help displayed.](../../threat-hunt/patchwork/screenshots/25_noriben_monitoring_preparation.png)

*Figure 25: Noriben v2.0.4 found and help displayed.*

For a safe independent validation, use a harmless training file only, not the malware. Analyze the original preserved reports instead.

3. Review the recorded timeline. The analyst clicked the file and Windows displayed an initialization error. Noriben nevertheless recorded Explorer starting the sample at 8:55:08 AM and a related file access/create event at 8:55:10 AM. The error dialog does not negate that process-start record.
![Figure 26: Windows initialization error; not proof that code did not run.](../../threat-hunt/patchwork/screenshots/26_quasarrat_unsuccessful_launch_error.png)

*Figure 26: Windows initialization error; not proof that code did not run.*

![Figure 27: Noriben recorded initial process creation and a related CreateFile event.](../../threat-hunt/patchwork/screenshots/27_noriben_quasarrat_execution_timeline.png)

*Figure 27: Noriben recorded initial process creation and a related CreateFile event.*

A separate Noriben report contained 11 process-start entries, 47 CreateFile entries, 317 registry set/delete entries and 28 network entries. Counts include background activity, not 28 malware connections; no attributable remote connection was established. CreateFile can mean opening an existing file. Secondary file content and task action execution were not independently verified.

## Step 8 – Preserve and review the evidence

1. Review Defender protection history. The earlier quarantine for BraveSetup.exe was reported before the 8:55 capture. A later screenshot showed the file present again, but its identity and causal relationship remain unverified.
![Figure 28: Earlier severe backdoor quarantine for BraveSetup.exe, before the monitored launch.](../../threat-hunt/patchwork/screenshots/28_defender_backdoor_quarantined.png)

*Figure 28: Earlier severe backdoor quarantine for BraveSetup.exe, before the monitored launch.*

![Figure 29: BraveSetup.exe observed in the related folder; hash not independently verified.](../../threat-hunt/patchwork/screenshots/29_quasarrat_secondary_file_present.png)

*Figure 29: BraveSetup.exe observed in the related folder; hash not independently verified.*

2. At 9:17 AM, Defender reported a severe backdoor involving BraveUpdate.exe, a task and related registry artifacts. The user selected removal, and Defender reported Threat removed.
![Figure 30: Defender reported severe backdoor quarantine, BraveUpdate.exe and scheduled-task artifacts.](../../threat-hunt/patchwork/screenshots/30_defender_backdoor_persistence_quarantined.png)

*Figure 30: Defender reported severe backdoor quarantine, BraveUpdate.exe and scheduled-task artifacts.*

![Figure 31: Defender displayed Threat removed for the second detection.](../../threat-hunt/patchwork/screenshots/31_defender_backdoor_persistence_removed.png)

*Figure 31: Defender displayed Threat removed for the second detection.*

3. Preserve existing logs and Noriben reports on a trusted evidence destination before snapshot recovery. Commands used in the original lab:
~~~powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational Sysmon.evtx
~~~
**Purpose:** Export Sysmon event records.

~~~powershell
wevtutil epl "Microsoft-Windows-Windows Defender/Operational" Defender.evtx
~~~
**Purpose:** Export local Defender events.

~~~powershell
wevtutil epl Microsoft-Windows-TaskScheduler/Operational TaskScheduler.evtx
~~~
**Purpose:** Export Task Scheduler events.

~~~powershell
Get-TimeZone | Out-File VM_TimeZone.txt
~~~
**Purpose:** Record clock context for the investigation.

~~~powershell
Get-ChildItem -File | Where-Object Name -ne 'evidence_sha256.csv' | Get-FileHash -Algorithm SHA256 | Export-Csv evidence_sha256.csv -NoTypeInformation
~~~
**Purpose:** Create an evidence manifest.

~~~powershell
Import-Csv evidence_sha256.csv | ForEach-Object { [PSCustomObject]@{File=(Split-Path $_.Path -Leaf); Verified=((Get-FileHash -LiteralPath $_.Path -Algorithm SHA256).Hash -eq $_.Hash)} }
~~~
**Purpose:** Compare current file fingerprints with the manifest.

![Figure 32: All 13 exported Windows evidence files verified before restore.](../../threat-hunt/patchwork/screenshots/32_windows_forensic_evidence_integrity.png)

*Figure 32: All 13 exported Windows evidence files verified before restore.*

All 13 files passed checks at collection. Post-restore, the TaskScheduler.evtx path was absent; it was exported previously, but a separate accessible copy was not confirmed. Do not restore a suspect snapshot merely to retrieve it.

## Recovery and validation

The analyst reported restoration. Scoped checks returned no active Defender threats, three suspect paths absent, no BraveUpdate task and the adapter not present.
![Figure 33: Post-restore checks: three paths absent, no named task or active threats returned.](../../threat-hunt/patchwork/screenshots/33_post_restore_vm_security_verification.png)

*Figure 33: Post-restore checks: three paths absent, no named task or active threats returned.*

~~~powershell
Get-MpComputerStatus | Select FullScanStartTime,FullScanEndTime,FullScanAge
~~~
**Purpose:** Review scan status timestamps.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1000,1001,1002; StartTime=[datetime]'2026-12-26'} -ErrorAction SilentlyContinue | Format-List TimeCreated,Id,Message
~~~
**Purpose:** Confirm start (1000), completion (1001), or interruption (1002) against the scan ID.

![Figure 34: Full-scan status timestamp; corresponding scan was interrupted, not completed.](../../threat-hunt/patchwork/screenshots/34_defender_post_restore_full_scan.png)

*Figure 34: Full-scan status timestamp; corresponding scan was interrupted, not completed.*

**Finding:** Figure 34 shows timestamps for a scan that was interrupted (Event 1002). The subsequent scan was confirmed complete: Event ID 1000 recorded the start at 10:40:02 AM HST, and Event ID 1001 recorded completion at 11:11:13 AM HST on December 26 with matching scan IDs. Defender displayed 1,596,106 files scanned and zero threats found (31 minutes, 9 seconds in the UI; 31 minutes, 10 seconds in the event). These checks support the restored baseline within scope; they do not guarantee the VM is malware-free.

![Figure 46: Completed full scan; zero threats found.](../../threat-hunt/patchwork/screenshots/46_defender_full_scan_completed.png)

*Figure 46: Completed full scan; zero threats found.*

![Figure 47: Defender start and completion events; matching scan IDs verified before redaction.](../../threat-hunt/patchwork/screenshots/47_defender_full_scan_event_verification.png)

*Figure 47: Confirmed Event IDs 1000 and 1001; private identifiers redacted. Keep the evidence VM offline.*

**Baseline snapshot:** VMware Snapshot Manager confirmed creation of a new post-restore baseline at 11:18:26 AM HST on December 26. The snapshot provides a recovery point for the next authorized training exercise; it is not independent proof of malware absence.

![Figure 48: Post-restore baseline snapshot created.](../../threat-hunt/patchwork/screenshots/48_winhunt01_verified_baseline_snapshot.png)

*Figure 48: VMware baseline snapshot confirmed; lab hostname masked.*

[Next: Defender threat hunting](../../detection-engineering/patchwork/kql/README.md)
