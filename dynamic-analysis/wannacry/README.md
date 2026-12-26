# Windows forensic monitoring (dynamic-analysis workflow)

[Back to walkthrough](../../malware/wannacry/README.md) · [Detection engineering](../../detection-engineering/wannacry/README.md)

**Scope:** The Windows portion examined existing endpoint activity and captured system behavior with Noriben and Sysmon. It is not a procedure to run live ransomware. A benign test marker was used; a sample access/rename occurred in the captured Windows environment. The analyst subsequently confirmed that clicking the DLL named .exe produced a Windows compatibility dialog and the direct launch was unsuccessful. No ransomware execution or malicious encryption was confirmed. Use a separate clean offline clone for the monitoring exercise. Do not transfer or launch the sample, load the DLL or disable endpoint protection to recreate the investigation.

**What is dynamic analysis?** Dynamic analysis is the examination of program or computer activity while monitoring tools record what happens. For example, an analyst can observe a harmless application creating a file or starting a program. In this lab, existing activity and harmless monitoring were examined; ransomware execution was not confirmed.

## Tools and software used

| Tool | What it does | How it was used in this investigation |
|---|---|---|
| Windows 11 VM | A virtual computer that provides a controlled environment for security testing. | Reviewed the existing sample and recorded the reported unsuccessful launch and file activity. |
| PowerShell | A Windows command-line tool that lets an analyst search computer records and perform checks. | Compared file hashes, reviewed security events, checked monitoring services and preserved evidence. |
| Microsoft Defender Antivirus | Protects Windows against malware and records detected threats and security actions. | Checked local records and later confirmed the matching file detection in Defender XDR. |
| Sysmon64 (System Monitor) | Keeps a detailed record of selected computer activity, such as programs starting, libraries loading and files being created. | Investigated four sample-name references, checked for the exact sample hash and identified a gap in file-creation logging. |
| Process Monitor (Procmon) | Records system activity in detail, including file access, programs starting, settings changes and network events. | Captured normal Windows activity and provided the raw records used by Noriben. |
| Noriben 2.0.4 | A forensic reporting tool that uses Procmon to collect activity and convert it into readable reports and timelines. | Produced two monitoring reports covering harmless test activity and file handling. |
| Python | A programming language and runtime used to run scripts. | Ran the Noriben monitoring and reporting script. |
| Windows Event Log / wevtutil | Stores Windows event records and provides a utility to export them for review. | Preserved the Sysmon and Defender event logs as EVTX files. |
| SHA-256 | Creates a digital fingerprint of a file, allowing its contents to be compared without running it. | Verified the Windows file matched the Kali file and checked the integrity of all 12 collected evidence files. |

**Why it matters:** Sysmon and Defender provided the recorded security evidence. Procmon and Noriben provided another view of system activity. PowerShell helped compare the results and preserve the records. Together, the tools supported an evidence-based assessment, not a confirmed ransomware execution.

## Step 6 – Verify existing Windows evidence

### 1. Verify the file's fingerprint

The investigation captured matching SHA-256 values on Kali and Windows. Existing sample transfers were documented in Sysmon. Do not transfer live malware as part of the exercise; use an approved evidence record, or hash an already-present harmless control.

~~~powershell
Get-FileHash -Path .\sghvvx2mz.exe -Algorithm SHA256
~~~
**Purpose:** For the already-preserved evidence only, calculate the SHA-256 digital fingerprint.

**Finding:** The Windows fingerprint matched the published hash and the Kali copy.

**Why it matters:** The matching value confirms the file identity with high confidence, not that the file was executed.

![Figure 24: Verified the Windows evidence copy matched the Kali SHA-256.](../../malware/wannacry/screenshots/24_windows_sample_hash_verification.png)

*Figure 24: Verified the Windows evidence copy matched the Kali SHA-256.*

### 2. Check Defender detections and Sysmon logging

~~~powershell
Get-MpThreatDetection | Select-Object ThreatID,InitialDetectionTime,ActionSuccess,Resources
~~~
**Purpose:** Review existing Defender detections. No records returned; not evidence of safety.

~~~powershell
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' | Select-Object LogName,IsEnabled,RecordCount
~~~
**Purpose:** Check that Sysmon logging is enabled and how many events are stored.

**Finding:** Defender returned no threat records in the query. Sysmon was enabled with **123,977** retained records.

**Why it matters:** Logging was available, but this count does not prove that every relevant type of activity was recorded.

![Figure 25: Defender returned no detections; Sysmon enabled with 123,977 retained records.](../../malware/wannacry/screenshots/25_defender_and_sysmon_status.png)

*Figure 25: Defender returned no detections; Sysmon enabled with 123,977 retained records.*

### 3. Investigate filename references

**What is a process?** A process is an instance of a program running on a computer. For example, opening Notepad starts a Notepad process. Sysmon Event ID 1 can record a program starting, including filenames mentioned by that program.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';StartTime=(Get-Date).AddHours(-1)} | Where-Object {$_.Message -match 'sghvvx2mz\.exe'} | Select-Object TimeCreated,Id,RecordId
~~~
**Purpose:** Find existing sample references. Four ID 1 records were returned. Review the actual Image and ParentImage in each event, not just the command line.

![Figure 26: Four process-creation events referenced the sample filename.](../../malware/wannacry/screenshots/26_sysmon_sample_activity.png)

*Figure 26: Four process-creation events referenced the sample filename.*

| Time (HST) | Record IDs | Reviewed result |
|---|---|---|
| 08:14:27 | 250869, 250870 | SCP and SSH transfer processes. |
| 08:15:19 | 250952, 250953 | SCP and SSH transfer processes. |

**Finding:** Four records mentioned the sample's filename, but the actual programs were authorized SCP/SSH file-transfer utilities.

**Why it matters:** A reference to a suspicious filename in a command does not mean that the suspicious file itself ran.

![Figure 27: Example SCP/SSH process details clarified transfer activity; private identifiers redacted.](../../malware/wannacry/screenshots/27_sysmon_process_creation_details.png)

*Figure 27: Example SCP/SSH process details clarified transfer activity; private identifiers redacted.*

### 4. Check for evidence of actual execution or loading

**What is an image load?** An image load occurs when Windows brings a program or supporting library into computer memory for use. For example, an application may use a Windows DLL to display a window. Sysmon Event ID 7 may record this activity if the appropriate logging is enabled.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1,7;StartTime=(Get-Date).AddHours(-1)} | Where-Object {$_.Message -match '6BFA823AFF6912DD150DF6CD779F567576C483F72A2FE07E7DA1A5C161D6AE53'} | Select-Object TimeCreated,Id,RecordId
~~~
**Purpose:** Search the recorded process creation and image-load events for the sample's exact SHA-256.

**Finding:** No exact hash matches were returned in the reviewed hour.

**Why it matters:** The available records did not confirm execution or DLL loading. Missing or incomplete logging prevents a broader conclusion.

![Figure 28: No exact sample SHA-256 match in the scoped ID 1/7 query.](../../malware/wannacry/screenshots/28_sysmon_exact_hash_check.png)

*Figure 28: No exact sample SHA-256 match in the scoped ID 1/7 query.*

## Step 7 – Monitor and correlate

### 1. Verify the monitoring tools

**What is correlation?** Correlation means comparing information from different sources to understand what happened. For example, an analyst may compare a file event in Noriben with a Sysmon record at the same time. Matching details can help confirm whether the records describe the same activity.

On a separate clean offline VM, use the installed monitoring tools and a benign test file. Keep Defender enabled.

~~~powershell
Get-Service -Name 'Sysmon*'
~~~
**Purpose:** Verify Sysmon64 was running.

If Python reports that Noriben.py is missing, locate the installed script in the lab tools folder rather than the evidence directory.

![Figure 29: Located the existing Noriben.py script after the missing-file error.](../../malware/wannacry/screenshots/29_noriben_script_not_found.png)

*Figure 29: Located the existing Noriben.py script after the missing-file error.*

~~~powershell
python .\Noriben.py --help
~~~
**Purpose:** From the installed Noriben directory, review available options. Version 2.0.4 was confirmed.

![Figure 30: Noriben 2.0.4 help output and running Sysmon64 service.](../../malware/wannacry/screenshots/30_noriben_path_and_sysmon_verification.png)

*Figure 30: Noriben 2.0.4 help output and running Sysmon64 service.*

### 2. Capture harmless test activity

~~~powershell
New-Item -ItemType Directory -Path C:\DFIR-Training\Benign-Monitoring -Force
~~~
**Purpose:** Prepare the output directory.

~~~powershell
python .\Noriben.py --timeout 60 --hashtype SHA256 --output C:\DFIR-Training\Benign-Monitoring --headless
~~~
**Purpose:** Capture system activity for approximately one minute using Process Monitor; no malware execution command is supplied.

While monitoring, create a harmless marker in another PowerShell window:

~~~powershell
Set-Content C:\DFIR-Training\Benign-Monitoring\training_marker02.txt 'Monitoring validation'
~~~
**Purpose:** Produce known, normal file activity.

![Figure 31: Created benign monitoring directory and harmless training file.](../../malware/wannacry/screenshots/31_noriben_benign_capture.png)

*Figure 31: Created benign monitoring directory and harmless training file.*

### 3. Review the captured activity

| Noriben report category | First capture (62.89 s) | Second capture (63.06 s) |
|---|---:|---:|
| Process creation | 25 | 11 |
| File create/open records | 502 | 111 |
| Registry value write records | 4,032 | 84 |
| TCP/UDP records | 4 | 6 |

**Finding:** Noriben captured two sessions lasting **62.89 seconds** and **63.06 seconds**. The first recorded the harmless marker and Windows Explorer accessing the sample; the second recorded Explorer renaming or moving it. The analyst also reported that clicking the file produced the Windows compatibility message “This app can't run on your PC.”

**Why it matters:** Opening a folder, accessing a file or changing its name is different from running malware. The actual DLL format was consistent with the unsuccessful direct launch, but the exact failure cause and a Defender block were not confirmed. The counts above represent recorded events, including normal Windows activity, not confirmed malicious actions.

### 4. Check for file-creation evidence in Sysmon

**What is Event ID 11?** Sysmon Event ID 11 records selected file creation or overwrite activity. For example, creating a harmless text document may generate this event when the appropriate logging is enabled. A missing event does not prove that no file was created.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=11;StartTime=(Get-Date).AddMinutes(-15)} | Where-Object {$_.Message -match 'training_marker02\.txt'} | Select-Object TimeCreated,Id,RecordId
~~~
**Purpose:** Look for independent file-creation telemetry. No recent ID 11 events were returned.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=11} -MaxEvents 1 -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,RecordId
~~~
**Purpose:** Check the most recent retained record.

**Finding:** No recent Event ID 11 records were returned. The latest retained record was November 8, 2026 at 09:34 HST.

**Why it matters:** Noriben reported the test marker, but Sysmon could not independently corroborate it in the reviewed period. This is a logging gap, not proof of no file activity.

![Figure 32: Latest retained Sysmon ID 11 record was November 8; recent coverage unavailable.](../../malware/wannacry/screenshots/32_sysmon_file_creation_coverage.png)

*Figure 32: Latest retained Sysmon ID 11 record was November 8; recent coverage unavailable.*

## Step 8 – Preserve the evidence

**What is evidence preservation?** Evidence preservation means protecting investigation records so they can be reviewed later. For example, an analyst can save a Windows event log and record its SHA-256 fingerprint. This helps another analyst verify the saved record has not changed.

From an administrator PowerShell, export only authorized lab records.

~~~powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\DFIR-Training\Benign-Monitoring\Sysmon.evtx
~~~
**Purpose:** Preserve Sysmon events.

~~~powershell
wevtutil epl "Microsoft-Windows-Windows Defender/Operational" C:\DFIR-Training\Benign-Monitoring\Defender.evtx
~~~
**Purpose:** Preserve Defender events.

~~~powershell
Get-ChildItem C:\DFIR-Training\Benign-Monitoring -File | Select-Object Name,Length
~~~
**Purpose:** Verify the collected files.

| Evidence type | Count | Meaning |
|---|---:|---|
| EVTX logs | 2 | Windows event records from Defender and Sysmon |
| Noriben reports | 8 | Procmon captures, CSV data, text reports and timelines from two sessions |
| Harmless training files | 2 | Known test files |

**Finding:** Twelve evidence files were collected.

![Figure 33: Two event logs, eight Noriben outputs and two benign files preserved.](../../malware/wannacry/screenshots/33_windows_forensic_evidence_export.png)

*Figure 33: Two event logs, eight Noriben outputs and two benign files preserved.*

~~~powershell
Get-ChildItem C:\DFIR-Training\Benign-Monitoring -File | Where-Object Name -ne 'evidence_sha256.csv' | Get-FileHash -Algorithm SHA256 | Export-Csv C:\DFIR-Training\Benign-Monitoring\evidence_sha256.csv -NoTypeInformation
~~~
**Purpose:** Record fingerprints of all twelve files.

~~~powershell
Import-Csv C:\DFIR-Training\Benign-Monitoring\evidence_sha256.csv | ForEach-Object { [PSCustomObject]@{File=(Split-Path $_.Path -Leaf);Verified=((Get-FileHash -LiteralPath $_.Path -Algorithm SHA256).Hash -eq $_.Hash)} }
~~~
**Purpose:** Recalculate each fingerprint and compare it with the saved value.

**Finding:** All 12 returned True.

**Why it matters:** Another analyst can verify that these collected records remained unchanged.

![Figure 34: All 12 Windows evidence files returned True on SHA-256 comparison.](../../malware/wannacry/screenshots/34_windows_evidence_integrity.png)

*Figure 34: All 12 Windows evidence files returned True on SHA-256 comparison.*

**Network analysis limitation:** No authenticated WannaCry PCAP was located; no genuine WannaCry traffic or Zeek results are claimed. A clean benign loopback capture or trusted pre-recorded, sanitized training trace can be analyzed separately. Do not replay malware traffic or reconnect the sample VM.

## Follow-up – Verify Windows VM security after the analysis

**What is a Microsoft Defender Offline scan?** A security scan performed outside the normal Windows session. For example, it can check for malicious software that might interfere with a regular antivirus scan.

**Objective:** Review the VM's security status before its next training exercise. This follow-up occurred after the original WannaCry analysis on December 25, 2026 HST.

From an administrator PowerShell:

~~~powershell
Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, Resources
~~~

**Purpose:** Check whether Defender returned recorded malware detections.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1000,1001,1002,1116,1117,2030; StartTime=(Get-Date).AddHours(-2)} -ErrorAction SilentlyContinue | Format-List TimeCreated, Id, Message
~~~

**Purpose:** Review scan activity and detection records from the last two hours.

| Time (HST) | Event ID | What it means |
|---|---:|---|
| 8:45:21 PM | 1000 | The full antivirus scan started. |
| 8:47:33 PM | 2030 | Defender scheduled an offline scan for the next restart. |
| 8:47:56 PM | 1002 | The full scan stopped before completion; RPC connection rundown was recorded. |

![Figure 47: Defender scan event review](../../malware/wannacry/screenshots/47_defender_scan_event_review.png)

*Figure 47: No threat detections returned; the full scan was interrupted and an offline scan was scheduled.*

~~~powershell
Get-MpComputerStatus | Select-Object FullScanStartTime, FullScanEndTime, FullScanAge
~~~

**Purpose:** Check whether a full scan has a recorded completion. The subsequent command returned blank scan times and a scan age of 4294967295; no full-scan completion was established.

**Initial finding:** No threat detections were returned by that query. An offline scan was seen in progress, but completion was not established from those records. The later full scan and portal detection are documented below. The scheduled offline scan does not establish that the interrupted full scan completed.

**Next action:** Keep the VM isolated, review remaining exclusions, preserve evidence and complete another full scan without restarting the VM. Use a verified clean pre-malware snapshot or fresh VM for future work. A scan with no detections is not proof that a system is clean.

**References:** [Microsoft Defender Offline scan](https://learn.microsoft.com/en-us/windows/security/threat-protection/microsoft-defender-antivirus/microsoft-defender-offline) · [Defender event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

## Follow-up – Defender XDR detection and case closure

**Objective:** Confirm the alert belongs to the analyzed sample, verify removal and close the authorized lab case without rerunning the file.

**What is Microsoft Defender XDR?** A security platform that brings alerts and evidence from computers and other services into one place. For example, an analyst can review a file detection, compare its fingerprint and see how the case was resolved.

### 1. Review the Defender alert

Open the WannaCrypt case in Microsoft Defender and review the overview and alert evidence. The portal showed **one medium-severity alert** on one lab device. The file was created by the authorized SCP transfer at 8:15:26 AM and Defender identified **Ransom:Win32/WannaCrypt!pz** at 8:15:36 AM on December 25 (portal-displayed times; timezone not independently verified).

![Figure 48: Defender XDR opened a medium-severity WannaCrypt alert for one lab device.](../../malware/wannacry/screenshots/48_wannacry_defender_alert.png)

*Figure 48: Defender XDR opened a medium-severity WannaCrypt alert for one lab device.*

![Figure 49: Defender recorded the SCP file creation and identified Ransom:Win32/WannaCrypt!pz.](../../malware/wannacry/screenshots/49_wannacry_file_detection_details.png)

*Figure 49: Defender recorded the SCP file creation and identified Ransom:Win32/WannaCrypt!pz.*

### 2. Correlate file identity and movement

The file was moved by Explorer to the Recycle Bin at 8:33:26 AM. The original and renamed file shared SHA-1 `6c7b038622396584e5b1947a05e5d33ca92b5ba1`. The Defender file page also showed the exact SHA-256 previously verified in Kali and Windows:

`6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53`

The file was unsigned, 75.78 KB, and the portal displayed **48/63** VirusTotal detections. This is a later reputation observation, separate from the original 41/64 result.

![Figure 50: Explorer moved the same file to the Recycle Bin; the SHA-1 fingerprints matched.](../../malware/wannacry/screenshots/50_wannacry_file_name_correlation.png)

*Figure 50: Explorer moved the same file to the Recycle Bin; the SHA-1 fingerprints matched.*

![Figure 51: The Defender file page showed the matching SHA-256, unsigned file and 48/63 VirusTotal detections.](../../malware/wannacry/screenshots/51_wannacry_defender_hash_verification.png)

*Figure 51: The Defender file page showed the matching SHA-256, unsigned file and 48/63 VirusTotal detections.*

**Finding:** Defender detected the same file analyzed in this lab. File detection is not proof that ransomware successfully ran.

### 3. Review remediation history and verify manual removal

Action Center → History returned zero actions for the selected one-week period. A local Defender event search did not return matching records. This does not negate the portal alert or establish that Defender quarantined the sample.

![Figure 52: Action Center history showed no actions in the selected one-week period.](../../malware/wannacry/screenshots/52_wannacry_remediation_history_no_results.png)

*Figure 52: Action Center history showed no actions in the selected one-week period.*

The analyst reported manually deleting the file. In administrator PowerShell, verify the original location:

~~~powershell
Test-Path -LiteralPath 'C:\Malware\WannaCry\sghvvx2mz.exe'
~~~

**Purpose:** Check if the known file still exists. Result: **False**.

~~~powershell
Get-MpThreat | Where-Object IsActive | Select-Object ThreatName, IsActive, Resources
~~~

**Purpose:** List recorded active Defender threats. Result: no records returned at the time checked.

![Figure 53: The original file path returned False and the active-threat query returned no records.](../../malware/wannacry/screenshots/53_wannacry_manual_removal_verification.png)

*Figure 53: The original file path returned False and the active-threat query returned no records.*

A separate Recycle Bin search returned no known renamed copies at the checked locations. **Limitation:** Manual removal was reported and the known locations were checked; automatic quarantine/remediation was not verified.

### 4. Verify full scan completion

~~~powershell
Get-MpComputerStatus | Select-Object FullScanStartTime, FullScanEndTime, FullScanAge
~~~

**Purpose:** Confirm the antivirus scan finished, rather than relying on a scan-start event.

| Check | Result (December 25, 2026 HST) |
|---|---|
| Start | 8:57:36 PM |
| End | 9:30:34 PM |
| Duration | 32 minutes, 58 seconds |
| Scan age | 0 days |

![Figure 56: The follow-up full scan completed at 9:30:34 PM HST; scan age was zero days.](../../malware/wannacry/screenshots/56_defender_final_full_scan_results.png)

*Figure 56: The follow-up full scan completed at 9:30:34 PM HST; scan age was zero days.*

The later local review recorded 48 separate training-artifact detections with successful actions; no matching WannaCry detection was returned by the scoped local query. The scan completion is verified, but it does not establish that the VM is completely clean.

### 5. Close the authorized lab case

Document the confirmed file detection, matching fingerprint, manual removal, full scan completion and limitations before closing. The Defender case was **Closed**, classified **Benign Positive** (authorized testing context), with the alert resolved and **zero active alerts**. The portal severity was Medium.

![Figure 54: Closing notes documented the authorized lab, manual removal and limitations.](../../malware/wannacry/screenshots/54_wannacry_case_closing_notes.png)

*Figure 54: Closing notes documented the authorized lab, manual removal and limitations.*

![Figure 55: Defender case closed as Benign Positive; alert resolved and zero active alerts.](../../malware/wannacry/screenshots/55_wannacry_case_resolution.png)

*Figure 55: Defender case closed as Benign Positive; alert resolved and zero active alerts.*

**Conclusion:** Confirmed malicious file detection in an authorized lab, followed by reported manual removal and case closure. No ransomware execution, encryption, spread, malicious installation or production compromise was confirmed. Retain CAT 3 as a simulated unsuccessful-activity label, not an actual unauthorized-access incident. Do not retry the launch. Use a verified clean snapshot or fresh VM for future exercises.

**References:** [Microsoft Defender Action Center](https://learn.microsoft.com/en-us/defender-xdr/m365d-action-center) · [Investigate Defender alerts](https://learn.microsoft.com/en-us/defender-xdr/investigate-alerts).

## Summary of Findings

| Check | Verified result |
|---|---|
| Sample identity | Windows and Kali SHA-256 matched |
| Direct launch | Analyst reported Windows compatibility error |
| Filename references | Four legitimate transfer-process records |
| Exact sample hash in scoped ID 1/7 query | No matches |
| Noriben | Two monitoring captures; benign activity and file handling recorded |
| Sysmon file creation | Recent ID 11 data unavailable |
| Evidence integrity | 12 of 12 Windows files verified |
| Defender follow-up | Confirmed matching malicious file; reported manual removal; full scan completed; case closed as Benign Positive |
| Network analysis | No authenticated WannaCry packet capture found |

**Conclusion:** Monitoring and the later Defender alert confirmed file presence, file handling and malicious file detection, but no confirmed ransomware execution, encryption or compromise. The missing telemetry limits the assessment.

[Next: Detection engineering](../../detection-engineering/wannacry/README.md)
