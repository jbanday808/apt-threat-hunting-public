# RKPRootkit: dynamic analysis practice and Windows response

[Malware case overview](../../malware/rkprootkit/README.md) · [Command reference](../../malware/rkprootkit/command-reference.md) · [Incident report](../../incident-response/rkprootkit/malware-report.md) · [Screenshot index](../../malware/rkprootkit/screenshot-plan.md) · [Kali static analysis](../../static-analysis/rkprootkit/README.md)

## Case overview

**What is dynamic analysis?** Dynamic analysis examines the activity a computer records while a program runs. For example, an analyst can observe a harmless text editor or a known file-creation event. The exercise below uses a harmless control, not the rootkit sample.

- **Goal:** Practice observing harmless Windows activity and distinguish it from evidence that a driver loaded.
- **Setup:** Clean Windows 11 lab, Python, Noriben, Microsoft Process Monitor, and Sysmon. No rootkit sample is needed.
- **What you did:** [Start with the benign control](#step-1-practice-dynamic-monitoring-with-a-harmless-control-on-windows-11), then review existing logs without running the sample.
- **What you found:** The benign PowerShell activity was observable. No sample-linked runtime capture was verified. [Incident report](../../incident-response/rkprootkit/malware-report.md)
- **What you’d do differently:** Confirm which Sysmon event types are collected before interpreting a blank search. Keep endpoint protections enabled.

**Goal:** Learn to observe a running process with Noriben, Microsoft Process Monitor and Sysmon, then distinguish a file detection from a driver-load finding. Use an authorized Windows 11 lab, Python 3 and the official tools. Do not execute the RKPRootkit sample. No sample-linked runtime capture was verified.

## Tools and software used

| Tool | What it does | How it was used |
|---|---|---|
| Windows 11 / PowerShell | Provides a lab environment and command interface. | Created and checked harmless control activity. |
| Process Monitor (Procmon) | Records selected program, file and system activity. | Supplied event data for the benign monitoring exercise. |
| Noriben / Python | Summarizes saved Process Monitor activity. | Reviewed the harmless control and authorized saved records. |
| Sysmon | Records selected Windows events. | Compared available event records with the monitoring evidence. |
| Microsoft Defender | Records malware detections and protective actions. | Reviewed existing quarantine evidence; no successful driver execution was confirmed. |

## Step 1: Practice dynamic monitoring with a harmless control on Windows 11

Use a clean, authorized Windows test VM with Microsoft Process Monitor and the official Noriben package. Keep `Noriben.py` and `Noriben.config` together. Use the Microsoft-signed Procmon executable selected by your Noriben configuration; if the configuration points to a separate folder, verify that copy. Leave external uploads disabled. If you have a previously authorized capture, use Step 2. **Never supply the rootkit to Noriben or load it to generate events.**

For this **harmless control only**, open Windows PowerShell as administrator in the clean test VM. Use this first window for Noriben and its reports:

~~~powershell
Set-Location 'C:\Tools\Noriben'
~~~

**What it does:** Switches PowerShell to the folder that contains `Noriben.py`. If the ZIP extracted into a nested folder, use that folder instead.

### If PowerShell cannot find Noriben.py

If you see **No such file or directory**, Python started but could not find the script in the current folder. A PowerShell window opened as administrator may start in `C:\Windows\System32`. You do not need to reinstall Python or move the script to System32.

<details>
<summary>Find and verify the correct folder</summary>

~~~powershell
Get-Location
~~~

**What it does:** Shows the folder PowerShell is using right now.

~~~powershell
Get-ChildItem -LiteralPath 'C:\Tools\Noriben', "$HOME\Downloads" -Filter 'Noriben.py' -File -Recurse | Select-Object FullName
~~~

**What it does:** Looks inside the two example locations and their subfolders for the script. If either folder does not exist, remove it from the command. If you only have the official Noriben ZIP, extract that tools ZIP first.

In the `Set-Location` command above, replace the example path with **the folder containing** the script, not the full path to the script. Then check:

~~~powershell
Test-Path -LiteralPath '.\Noriben.py' -PathType Leaf
~~~

**What it does:** Returns `True` if the script is in your current folder. Continue only when it does.

</details>

### If Noriben cannot find Procmon

Check that the tools below are together in the folder you just opened. If your Noriben configuration uses a different Procmon filename, check for that name instead.

<details>
<summary>List the expected tools</summary>

~~~powershell
Get-ChildItem -LiteralPath . -File | Where-Object { $_.Name -in 'Noriben.py','Noriben.config','Procmon.exe' } | Select-Object Name
~~~

**What it does:** Shows which of the three expected files are in the current folder. If Procmon is missing, use only [the official Microsoft download](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon).

</details>

### Verify the tools and start monitoring

~~~powershell
Get-AuthenticodeSignature -LiteralPath '.\Procmon.exe' | Select-Object Status, @{Name='Signer';Expression={$_.SignerCertificate.Subject}}
~~~

**What it does:** Checks whether the Procmon executable has a valid digital signature and shows who signed it.

If the configured Procmon executable is in a separate folder, replace `.\Procmon.exe` with that exact path. Continue only if the status is **Valid** and the signer is **Microsoft**. When Noriben starts, confirm the `Using procmon EXE` line names the checked file.

~~~powershell
py -3 .\Noriben.py --help
~~~

**What it does:** Displays Noriben’s available options without starting a capture.

~~~powershell
New-Item -ItemType Directory -Path "$HOME\DFIR-Training\Noriben" -Force -ErrorAction Stop
~~~

**What it does:** Creates the parent folder before Noriben creates the timestamped folder for this run. If Noriben says **Unable to create output directory**, verify the parent exists and retry with a fresh timestamp.

~~~powershell
$Out = Join-Path "$HOME\DFIR-Training\Noriben" (Get-Date -Format 'yyyyMMdd-HHmmss')
~~~

**What it does:** Sets a timestamped path under your profile so this run’s results don’t mix with earlier runs. This line does not create the folder.

~~~powershell
py -3 .\Noriben.py --timeout 90 --output "$Out" --headless
~~~

**What it does:** Starts a 90-second capture and saves the results to `$Out` without opening the report automatically.

Once monitoring starts, run the next command in a **second, normal PowerShell window**. It launches a child PowerShell process that writes one harmless text file.

~~~powershell
powershell.exe -NoProfile -Command "Set-Content -LiteralPath (Join-Path ([Environment]::GetEnvironmentVariable('TEMP')) 'noriben-benign-control.txt') -Value 'Benign DFIR control'"
~~~

**What it does:** Starts a fresh PowerShell process without loading your profile and writes one harmless text file to the temporary folder.

When Noriben finishes, go back to the **first** PowerShell window. `$Out` exists only in the window where you set it. If you need to use a different window, set `$Out` there to the exact run folder shown by Noriben.

~~~powershell
Get-ChildItem -LiteralPath $Out -File | Select-Object Name,Length
~~~

**What it does:** Lists the files Noriben saved and shows their sizes in bytes.

~~~powershell
Get-ChildItem -LiteralPath $Out -Filter *.txt | Select-String -SimpleMatch 'noriben-benign-control.txt'
~~~

**What it does:** Searches the text summary for the control filename. If it’s blank, check the timeline CSV before concluding the capture missed the file.

~~~powershell
Get-ChildItem -LiteralPath $Out -Filter '*_timeline.csv' -File | Select-String -SimpleMatch 'noriben-benign-control.txt'
~~~

**What it does:** Looks for the harmless control in the event-by-event timeline, which may include rows not shown in the text summary.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,11; StartTime=(Get-Date).AddMinutes(-15)} | Where-Object { $_.Message -like '*noriben-benign-control.txt*' } | Format-List TimeCreated,Id,RecordId,Message
~~~

**What it does:** Searches the last 15 minutes of Sysmon for process starts (Event 1) and file creation (Event 11) mentioning the control filename. It shows the time and record ID so you can compare the entries.

Event 1 shows a process start and Event 11 can show file creation. If both appear, compare ProcessGuid, time and path, and corroborate the file operation in Noriben or the original Procmon trace. If Event 11 is absent, record that the control was not observed by that source. This test does not verify Event 6 or rootkit behavior.

**Verified control result:** The Noriben timeline recorded PowerShell PID **5440** creating the harmless file at **10:38:35 a.m. HST (20:38:35 UTC)**. Sysmon Event **1**, record **248415**, corroborated the process start. No matching Event **11** was found in the checked window. The text summary was blank for the control, but the timeline showed it.

### If the capture finishes but the control is missing

Check that `$Out` points to the current run and that you wrote the test file **after** monitoring started. If the text summary and timeline both have no match but the saved PML exists, open a working copy in Procmon with live capture off and filter for `noriben-benign-control.txt`. Compare the process, path, and time against any Sysmon events. If a source still has no match, record it as **not observed in that source**. Do not introduce a malware sample to test the setup.

## Step 2: Review existing runtime evidence without running a sample

**What is runtime evidence?** Runtime evidence is information recorded while a program or component is active. For example, a program-start record may identify a process at a particular time. A capture must be tied to the exact sample before its events can be attributed to that sample.

Only attribute a third-party capture to this sample if its acquisition record ties it to the **full** driver SHA-256. Use a verified working copy of the PML, not the original.

You can start here without running the control. Open PowerShell in the Noriben folder and set a separate destination for this review. If you cannot find the script, [use the folder check from Step 1](#if-powershell-cannot-find-noribenpy).

~~~powershell
Set-Location 'C:\Tools\Noriben'
~~~

**What it does:** Switches PowerShell to the folder containing `Noriben.py`. Use the actual folder if it differs from this example.

~~~powershell
New-Item -ItemType Directory -Path "$HOME\DFIR-Training\Noriben-Review" -Force -ErrorAction Stop
~~~

**What it does:** Creates a separate parent folder for reviewing saved evidence so it does not mix with a live test.

~~~powershell
$Out = Join-Path "$HOME\DFIR-Training\Noriben-Review" (Get-Date -Format 'yyyyMMdd-HHmmss')
~~~

**What it does:** Sets a separate, timestamped output path for the saved-capture review so it doesn’t mix with a live test.

~~~powershell
$Pml = 'C:\path\to\authorized-capture.pml'
~~~

**What it does:** Points Noriben to the verified working copy of your Process Monitor capture. Replace the example path with the real `.pml` path.

~~~powershell
py -3 .\Noriben.py --pml "$Pml" --output "$Out" --headless
~~~

**What it does:** Summarizes the saved capture and writes the results to `$Out`. It does not rerun anything recorded in the capture.

A capture must overlap the activity you are trying to verify. A later PML cannot establish what happened before it started. No sample-linked runtime capture was verified for the reported load attempt. **RKPRootkit runtime behavior was not assessed.** See the [incident report](../../incident-response/rkprootkit/malware-report.md) for the scope and findings.

## Seven-step incident response

**What is incident response?** Incident response is the process of investigating and addressing a confirmed security incident. For example, an authorized response may preserve records, isolate an affected system and verify recovery. The recorded Windows actions and the suggested response checklist are distinct.

Use this lab response checklist when an alert appears. The figures show the lab baseline and Windows response, not a capture of rootkit execution. The seven labels are a teaching checklist; see [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) for current incident-response guidance.

1. **Preparation:** Confirm authorization, name the response owner, and identify an offline evidence destination. Record the baseline snapshot and allowed actions before the exercise.

   **Figure 25.** The baseline snapshot dialog was prepared before the sample transfer.

   ![The baseline snapshot dialog was prepared before the sample transfer.](../../malware/rkprootkit/dynamic/screenshots/25_pre_transfer_snapshot.png)
2. **Detection:** Record the actual Defender alert, resource path and checksum. An alert is not evidence of a driver load.

   **Figure 26.** The second Windows copy matched the sample checksum. This proves presence, not execution.

   ![The second Windows copy matched the sample checksum. This proves presence, not execution.](../../malware/rkprootkit/dynamic/screenshots/26_windows_exact_driver_checksum.png)

   **Figure 27.** The Defender detection history records a successful action against the Downloads copy.

   ![The Defender detection history records a successful action against the Downloads copy.](../../malware/rkprootkit/dynamic/screenshots/27_defender_detection_record.png)
3. **Analysis:** Compare Defender, Sysmon, Code Integrity, and System records by time and path. Local Defender recorded 1116/3146 and 1117/3147 for the Downloads copy; a separate path remained after the scan. No driver load was confirmed.
4. **Containment:** Keep the lab guest offline while an unremediated copy is present. Do not restore a quarantined file. Preserve and verify the log exports before cleanup or revert. For a real incident, coordinate isolation and evidence collection with the incident lead.

   **Figure 28.** Protection History confirms quarantine of the Downloads copy only.

   ![Protection History confirms quarantine of the Downloads copy only.](../../malware/rkprootkit/dynamic/screenshots/28_defender_quarantined_download.png)

   **Figure 29.** Windows shows the guest’s network adapter disconnected.

   ![Windows shows the guest’s network adapter disconnected.](../../malware/rkprootkit/dynamic/screenshots/29_windows_network_isolation.png)
5. **Eradication:** Address every verified Windows copy separately. Do not assume one quarantine cleaned the other path. Follow the approved playbook for actual incidents.
6. **Recovery:** For this disposable lab, use a verified pre-transfer snapshot only after external evidence passes its checksum check. Before reconnecting, [verify recovery on Windows](#verify-recovery-on-windows).

   #### Recovery evidence

   **Figure 45.** The five known sample paths all returned `False`.

   ![The five known sample paths all returned False.](../../malware/rkprootkit/dynamic/screenshots/45_recovery_sample_paths.png)

   **Figure 46.** No matching driver service was listed, and Defender reported normal mode with antivirus and real-time protection enabled.

   ![No matching driver service was listed, and Defender reported normal mode with antivirus and real-time protection enabled.](../../malware/rkprootkit/dynamic/screenshots/46_recovery_driver_defender_checks.png)

7. **Post-incident activity:** Close out the chronology and record confirmed findings, gaps, and a follow-up owner. Verify forwarder delivery separately. No production incident or driver execution was confirmed.

<a name="recovery-evidence"></a>

### Verify recovery on Windows

**What is quarantine?** Quarantine is a protective action that restricts access to a suspicious file. For example, Defender may record moving or restricting a detected file. Quarantine of one copy does not establish that every copy was removed or that the computer is fully clean.

Keep the VM offline while you verify recovery. Preserve new evidence before reverting. Run the following in PowerShell **inside the lab VM**, not on the host. These checks do not delete, restore, or load anything.

~~~powershell
$Sample = '58b7af8b7155b9adca5610fc5b6429b09e0101504d63b673cf5258c7b9631d65'
~~~

**What it does:** Sets the sample identifier used in the known archive and driver filenames.

~~~powershell
@(
    "$env:USERPROFILE\Downloads\notmalware.sys"
    "$env:USERPROFILE\Downloads\$Sample.zip"
    'C:\Malware\Rootkit\notmalware.sys'
    "C:\Malware\Rootkit\$Sample.sys"
    "C:\Malware\Rootkit\$Sample.zip"
) | ForEach-Object {
    [pscustomobject]@{ Present = (Test-Path -LiteralPath $_); Path = $_ }
}
~~~

**What it does:** Checks the five known paths. `False` means that exact path was not found; it does not tell you how the file was removed or whether it exists elsewhere.

~~~powershell
Get-CimInstance Win32_SystemDriver |
    Where-Object { $_.PathName -match "(?i)notmalware\.sys|$Sample" } |
    Select-Object Name,State,StartMode,PathName
~~~

**What it does:** Looks for a currently listed driver service whose path matches the known filename or sample identifier. No rows does not rule out an earlier load or a different path.

~~~powershell
Get-MpComputerStatus |
    Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled
~~~

**What it does:** Displays Defender's running mode and whether antivirus and real-time protection are enabled. This is a protection-status check, not a malware scan.

**Lab result:** All five known paths returned `False`, no matching driver service was listed, and Defender reported `Normal / True / True`. These are point-in-time results. They do not establish whether the earlier reported load attempt succeeded, certify the VM as clean, or independently verify that a baseline was restored.

See the [MITRE ATT&CK mapping](../../threat-hunt/rkprootkit/mitre-attack.md) for the distinction between lab observations and possible adversary behavior.

## Findings and limitations

| Check | What was found | What it means |
|---|---|---|
| Benign monitoring | Known PowerShell control activity was observable. | The exercise demonstrated monitoring of harmless activity. |
| Defender | Downloads copy was detected and quarantined. | A protective action was recorded for one copy. |
| Runtime evidence | No sample-linked capture or driver load was confirmed. | Rootkit execution and behavior remained unverified. |
| Post-revert check | Three known sample paths were absent. | The selected path check does not establish complete host integrity. |

**Conclusion:** The monitoring exercise and endpoint-response evidence do not establish that the rootkit executed.

## Mitigations

- **Keep Defender and driver protections enabled:** Do not restore a quarantined sample or create exclusions for the exercise. Use a harmless control or approved saved capture.
- **Reduce risky driver loads:** Review Microsoft’s [recommended driver block rules](https://learn.microsoft.com/en/windows/security/threat-protection/windows-defender-application-control/microsoft-recommended-driver-block-rules). Pilot App Control policies in audit mode on a clean test system, review impacts on required drivers, then enforce with approval and a rollback plan. Do not assume a policy covers this exact sample without evidence.
- **Verify recovery separately from quarantine:** Check each known resource path and Defender’s status after approved recovery. If kernel execution is suspected in production, escalate to incident response and use the approved recovery or rebuild process rather than relying on a clean scan.

**References:** [Noriben](https://github.com/Rurik/Noriben) · [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) · [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
