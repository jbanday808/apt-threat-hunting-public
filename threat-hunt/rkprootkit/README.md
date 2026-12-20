# RKPRootkit: proactive threat hunt

[Threat Hunt index](../README.md) · [Digital forensics](../../digital-forensics/rkprootkit/README.md) · [Static analysis and monitoring](../../malware/rkprootkit/README.md) · [Command reference](../../malware/rkprootkit/command-reference.md) · [Incident report](incident-report.md) · [Screenshot index](../../malware/rkprootkit/screenshot-plan.md)

**Lab role:** Threat Hunter. **Question:** Did preserved Windows records show that this exact driver loaded? **Scope:** One authorized lab endpoint, YOUR_LAB_HOST, December 20, 2026, **17:30–18:30 UTC (7:30–8:30 a.m. HST)**. Do not run malware to generate evidence. See the [MITRE ATT&CK mapping](#mitre-attck-mapping) for what the hunt considered and what the logs could establish.

## Before you start: lab values used in this guide

These examples use the recorded Windows 11 lab VM. Its private hostname is shown as **YOUR_LAB_HOST**. Replace that name in **every** SPL example with your VM's indexed host value. The index names below are the actual names used in the worked example, not universal defaults.

| Value | Worked example | What to do in your lab |
| --- | --- | --- |
| Sysmon index | **sysmon** | Keep it if your Sysmon data lands there; otherwise use the inventory result. |
| Defender Operational index | **windows** | The case returned 19 records from this index. Confirm your source and index before searching. |
| Windows lab host | **YOUR_LAB_HOST** | Copy the value in the Splunk **host** column, which may differ from the VM display name. |
| Primary time window | **Dec. 20, 2026, 17:30–18:30 UTC** | Set the same absolute window to reproduce the documented case or choose a fixed window for your own data. |
| Offline review files | Sysmon.evtx, System.evtx, Defender.evtx and the SHA-256 manifest | Export working copies from your verified evidence and point the Step 4 PowerShell command at that folder. No raw evidence is included here. |

**No Splunk access?** Start with the verified EVTX workflow in Step 4. **No access to the case logs?** Use your own authorized lab data. The recorded counts are examples to compare against, not expected results from a different VM.

## Step 1: State the hypothesis and verify the inputs

### Hypothesis

If this exact driver loaded during the hunt window and Windows recorded the load with a SHA-256 checksum, the old Sysmon log should contain the same checksum in an Event 6 record. If there are no driver-load records in the window, we cannot test that idea for the window.

Work from the verified evidence copy, not the reverted VM's current logs. Match each exported file to its recorded checksum by filename. Use the original event's UTC timestamp for the timeline.

## Step 2: Check what Splunk collected

Open **Search & Reporting** in your own Splunk lab, choose **Absolute** in the time picker and confirm the display time zone. Start with this inventory to identify the VM's host value and check the example indexes.

~~~spl
index IN (sysmon, windows)
| stats count by index host source sourcetype
~~~

**What it does:** Lists which hosts and log sources appear in the two example indexes during the selected time range.

On the Sysmon and Defender rows, note the host and source. Replace **YOUR_LAB_HOST** in the searches below. If a row is missing, check the time range and your accessible indexes before treating that source as unavailable. Confirm the event ID field in one raw row.

~~~spl
index=sysmon host=YOUR_LAB_HOST
| stats count by EventCode
~~~

**What it does:** Counts each kind of Sysmon event for the lab host so you can see whether driver-load events were collected.

Event 1 does not establish Event 6 coverage. Check how many driver-load events can actually be searched by checksum:

~~~spl
index=sysmon host=YOUR_LAB_HOST EventCode=6
| stats count AS driver_loads count(eval(match(_raw,"(?i)SHA256=[0-9a-f]{64}([^0-9a-f]|$)"))) AS with_sha256
~~~

**What it does:** Counts recorded driver loads and separately counts how many include a full SHA-256 you can search.

If there are no usable Event 6 rows, record a coverage gap, not a negative match.

## Step 3: Search for the exact driver

~~~spl
index=sysmon host=YOUR_LAB_HOST EventCode=6
| regex _raw="(?i)SHA256=58b7af8b7155b9adca5610fc5b6429b09e0101504d63b673cf5258c7b9631d65([^0-9a-f]|$)"
| table _time host ImageLoaded Hashes SignatureStatus
~~~

**What it does:** Searches driver-load records for the exact sample checksum and displays the recorded path and signature status.

Open any matching raw event. Record UTC, host, path, full SHA-256 and event record ID. A match documents a recorded driver load, not persistence or concealment. If the table is blank but a raw event exists, check search-time field extraction.

## Step 4: Cross-check the preserved Sysmon and System logs

Set the review folder to your verified exports. Set the time bounds once.

~~~powershell
$Review = 'C:\path\to\verified\review\copies'
~~~

**Choose the folder.** Tells PowerShell where you saved your verified copies of the Windows logs.

**Figure 42.** The Sysmon review copy and its original SHA-256 manifest were exported.

![The Sysmon review copy and its original SHA-256 manifest were exported.](screenshots/42_sysmon_review_exports.png)

~~~powershell
$Start = ([datetimeoffset]'2026-12-20T17:30:00Z').LocalDateTime
~~~

**Set the starting time.** Converts 17:30 UTC to the analysis computer’s local time so the search starts at the intended moment.

~~~powershell
$End = ([datetimeoffset]'2026-12-20T18:30:00Z').LocalDateTime
~~~

**Set the ending time.** Converts 18:30 UTC the same way so both logs use the same one-hour window.

~~~powershell
$Loads = @(Get-WinEvent -FilterHashtable @{Path=(Join-Path $Review 'Sysmon.evtx'); Id=6})
~~~

**Read the historical load records.** Opens the saved Sysmon file and collects only records that Windows logged as driver loads (Event 6).

~~~powershell
@($Loads | Where-Object { $_.Message -match '\bSHA256=[0-9a-f]{64}\b' }).Count
~~~

**Count records with a checksum.** Shows how many of those historical records contain a full SHA-256, the value used to match the exact file.

~~~powershell
@($Loads | Where-Object { $_.TimeCreated -ge $Start -and $_.TimeCreated -lt $End }).Count
~~~

**Count records in the hunt window.** Shows how many driver-load records are available during the hour you’re investigating. It includes the start and excludes the end.

~~~powershell
$Loads | Where-Object { $_.Message -match '\bSHA256=58b7af8b7155b9adca5610fc5b6429b09e0101504d63b673cf5258c7b9631d65\b' } | Format-List TimeCreated,RecordId,Message
~~~

**Look for the exact file.** Compares the known driver checksum with each historical load record and shows the time and record number for any hit.

~~~powershell
Get-WinEvent -FilterHashtable @{Path=(Join-Path $Review 'System.evtx'); Id=7045; StartTime=$Start; EndTime=$End} | Where-Object { $_.TimeCreated -lt $End } | Format-List TimeCreated,RecordId,Message
~~~

**Look for service installation.** Checks the saved System log for new service records during the same hour. Installation and execution are different things.

Count the checksum-bearing denominator, count the actual hunt-window records, and then read any exact hits. Event 7045 documents a service installation, not execution. No records within scope and a missing log file are different outcomes.

## Step 5: Confirm Defender actions and check Splunk delivery

~~~powershell
Get-WinEvent -FilterHashtable @{Path=(Join-Path $Review 'Defender.evtx'); Id=1116,1117} | Where-Object { $_.RecordId -in 3146,3147 } | Format-List TimeCreated,Id,RecordId,Message
~~~

**What it does:** Finds the two known Defender records in the saved log and displays the detection and quarantine details.

For this lab, 1116/3146 was the Downloads detection and 1117/3147 recorded quarantine. Inspect the exact resource and action. The separate copy was not covered by this quarantine.

**Figure 32.** Preserved Defender records pair detection and quarantine for the Downloads copy.

![Preserved Defender records pair detection and quarantine for the Downloads copy.](screenshots/32_defender_detection_and_quarantine.png)

**Figure 33.** Defender recorded the start and end of the targeted scan, not a second quarantine.

![Defender recorded the start and end of the targeted scan, not a second quarantine.](screenshots/33_defender_targeted_scan_events.png)

In Splunk, set **Last 24 hours** when recreating the delivery comparison. First inventory Defender records, then check those two exact record IDs. The live index observed in this lab was **windows**.

~~~spl
index=windows host=YOUR_LAB_HOST source="*Defender*"
| rex field=_raw "<EventRecordID>(?<record_id>[0-9]+)</EventRecordID>"
| rex field=_raw "<EventID[^>]*>(?<event_id>[0-9]+)</EventID>"
| table _time record_id event_id
| sort 0 _time
~~~

**What it does:** Pulls event IDs and record IDs from indexed Defender logs and lists them in time order for comparison with the local export.

**Figure 43.** Splunk found 19 Defender events in the Windows index for the 24-hour check.

![Splunk found 19 Defender events in the Windows index for the 24-hour check.](screenshots/43_splunk_defender_index_inventory.png)

~~~spl
index=windows host=YOUR_LAB_HOST source="XmlWinEventLog:Microsoft-Windows-Windows Defender/Operational"
| regex _raw="<EventRecordID>314[67]</EventRecordID>"
| table _time _raw
~~~

**What it does:** Looks for the exact detection and quarantine record IDs in Splunk so you can check whether both local records arrived.

**Figure 44.** The exact detection and quarantine record IDs were not found in the indexed results.

![The exact detection and quarantine record IDs were not found in the indexed results.](screenshots/44_splunk_defender_records_not_found.png)

Record IDs are channel- and host-specific. A missing indexed copy does not negate the local remediation or diagnose why delivery differed.

For your own lab, search the same Defender channel by action type instead of reusing this case's record numbers. Keep the absolute case window and change the host value.

~~~spl
index=windows host=YOUR_LAB_HOST source="*Defender*"
| rex field=_raw "<EventID[^>]*>(?<event_id>[0-9]+)</EventID>"
| search event_id IN (1116,1117,1118)
| table _time event_id _raw
~~~

**What it does:** Lists Defender detections, successful actions and failed actions so you can check the affected file path in each record.

Open the raw row to confirm the exact file path and action. If your Defender source is not indexed, use the saved Defender EVTX rather than assuming no detection occurred.

## Step 6: Write the finding and limits

| Check | Verified result | Limit |
| --- | --- | --- |
| Preserved Sysmon | Zero exact matches across 21 retained Event 6 records with SHA-256. | Zero Event 6 rows in the hunt window; coverage not established. |
| Preserved System | Zero Event 7045 records in the hunt window. | Other installation or load paths were not ruled out. |
| Preserved Defender | Local detection and quarantine of the Downloads copy confirmed. | That action did not cover the separate Windows copy. |
| Splunk Defender | 19 events indexed in the 24-hour check; the two exact local records were not found. | Delivery-gap cause not established. |

**Disposition:** CAT 0 training. Analyst reported copying but not executing the sample. No driver load or compromise was confirmed. Local EVTX findings are not results of the example Splunk Sysmon searches.

**Next check:** Verify Event 6 and SHA-256 retention on a known-good lab system during normal approved activity. Corroborate local and Splunk records by UTC and record ID. Escalate a confirmed suspicious driver load under the approved response workflow; avoid auto-blocking based on a filename alone.

## Mitigations

| Priority | Action | How to verify |
| --- | --- | --- |
| Close the driver-load visibility gap | Review Sysmon Event 6 configuration, SHA-256 collection, forwarding, and retention for managed Windows hosts. | During approved normal activity, compare an expected [Sysmon driver-load record](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) from the same host in the local log and Splunk by UTC time, event record ID, and checksum. If no qualifying event occurs, report coverage as unverified. |
| Fix missing Defender records | Review the forwarder’s Defender input, target index, and parsing with the logging owner. | Compare known local record IDs with indexed results over the same window. Record exactly which events arrived. |
| Escalate corroborated findings | Preserve the raw events and notify the incident lead when an unexpected driver load is corroborated. Apply approved containment if warranted. | Document the decision, owner, time, and evidence. Do not auto-block based on a filename alone. |

## MITRE ATT&CK mapping

ATT&CK names what an adversary does. Use this table to connect the hunt to possible behaviors, not to label the lab as a compromise. **No adversary technique was confirmed.** The sample was copied for training, and Defender detected and quarantined the Downloads copy. Neither fact shows that the driver loaded.

| Technique | What it means | What the evidence supports |
| --- | --- | --- |
| [T1014 · Rootkit](https://attack.mitre.org/techniques/T1014/) | Hiding software or activity from normal system inspection. | **Hunt context only.** No exact checksum match in 21 retained Sysmon Event 6 records with SHA-256, and no Event 6 records in the scoped hour. Driver loading in that hour was **not assessed**; concealment was not demonstrated. Even a matching load record would not, by itself, prove concealment. |
| [T1543.003 · Windows Service](https://attack.mitre.org/techniques/T1543/003/) | Creating or changing a Windows service to run code, sometimes for persistence. | **Checked, not observed in the reviewed records.** No System Event 7045 entries appeared in the scoped hour. This does not rule out changes to an existing service or other ways a driver could load. |
| [T1068 · Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) | Exploiting a flaw to gain higher access. | **Not assessed.** The file format and antivirus label do not establish exploitation, abuse of a vulnerable driver, or a change in privileges. |

## Command overview

### Threat hunt: PowerShell and SPL

| **Command**                                      | **What it does**                                                                           |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| `$Review / $Start / $End`                        | Set the review folder and time bounds before searching.                                    |
| `Get-WinEvent -FilterHashtable with Path and Id` | Read the specified event IDs from a preserved EVTX copy, optionally limited by time.       |
| `Where-Object / Count`                           | Narrow records to the scoped window or SHA-256-bearing rows, then count them.              |
| `Where-Object -match / Format-List`              | Find the exact checksum and display the raw event message, time, and record ID for review. |
| `System 7045 / Defender 1116 and 1117 filters`   | Check service installation, detection, and remediation separately.                         |
| `index=… host=… source=…`                        | Limit a Splunk search to the right index, lab host, and log source.                        |
| `stats count by EventCode`                       | Show which event IDs are available during the search window.                               |
| `stats / eval / match`                           | Count driver-load records and how many contain SHA-256.                                    |
| `regex _raw`                                     | Keep only raw records matching the exact checksum or selected Defender record IDs.         |
| `rex field=_raw`                                 | Extract event and record IDs from the Windows XML.                                         |
| `table / sort 0 _time`                           | Show the fields you need and arrange the full result set by time.                          |

**References:** [Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events) · [Defender event reference](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) · [Splunk regex reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/search-commands/regex)
