# SOC343 – WinRAR Zero-Day Path Traversal Vulnerability (CVE-2025-8088)

[Incident response index](../README.md) · [Portfolio home](../../README.md) · [Incident report template](../../templates/incident-report.md)

> **Training environment:** HTB SOC Range / LetsDefend. This report describes a simulated security incident, not a production compromise. Evidence is summarized; no credentials, raw logs, malware samples, live malicious URLs or malware-execution commands are published.

## Case details

| Field | Value |
|---|---|
| Alert / case ID | SOC343 / Event 321 |
| Analyst | James Banday, Incident Responder |
| Incident type | Malware |
| Severity | Critical |
| Category | Training and Exercises |
| Affected endpoint | Stewart |
| Simulated incident date | August 15, 2025 (UTC) |
| Investigation date | December 31, 2026 (HST) |
| Disposition | True Positive |
| Confirmed response | Endpoint containment and targeted eradication |
| Final simulator results (reopened investigation) | 100% success rate; score 40; 4 minutes of recorded investigation time |

## Overview – What is CVE-2025-8088?

CVE-2025-8088 is a security vulnerability in Windows WinRAR that allows a malicious archive to place files outside their intended extraction location. ESET identified exploitation in the wild in July 2025, and WinRAR 7.13 introduced a fix.

**Example:** In this scenario, a malicious archive disguised as a résumé resulted in suspicious files being placed in temporary and Startup folders.

## Incident response summary

**Summary:** On December 31, 2026 HST, the Cyber Threat Hunter investigated SOC343 using Sysmon, PowerShell, Log Management, Endpoint Security and VirusTotal. Evidence confirmed malicious archive extraction, suspicious file creation and a successful registry modification on Stewart. Three malicious file hashes were verified, the workstation was contained, and targeted file and registry remediation was completed. The alert was classified as a True Positive; full recovery and C2 communication were not independently established. **CAT 7 – Malicious Logic (simulated training label).**

**What this means:** A deceptive archive caused a vulnerable application to place malicious files on a workstation. The analyst isolated the affected system and remediated identified threats.

**What is CAT 7 – Malicious Logic?** In the [DoD incident reporting framework (CJCSM 6510.01B, Table B-A-2)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf), Category 7 describes unauthorized malicious software installation without remote interactive control. Here it is an illustrative training label, not a formal production incident classification.

**Example:** Malicious file placement and persistence-related registry modification were verified, while remote interactive control was not independently established. The investigation itself remains Training and Exercises (CAT 0).

## The 5 Ws

| Question | Answer |
|---|---|
| Who | James Banday, Incident Responder; affected lab user LetsDefend. |
| What | Malicious WinRAR archive extraction and persistence-related activity. |
| When | August 15, 2025 UTC; investigated December 31, 2026 HST. |
| Where | Stewart, a Windows lab workstation (172.16.17.183). |
| Why | Validate the malware alert, determine impact, contain the threat and remediate identified artifacts. |

## Tools and evidence sources

| Tool | Purpose |
|---|---|
| HTB SOC Range Endpoint Security | Reviewed endpoint activity and verified isolation. |
| Log Management | Corroborated process creation, file creation and registry modification. |
| Sysmon | Reviewed native Event IDs 1, 11 and 13; Event ID 7 records were unavailable. |
| PowerShell | Verified file sizes, timestamps, cryptographic hashes and targeted remediation. |
| VirusTotal | Reviewed existing malicious-file reputation reports by hash. |
| Microsoft Defender | Checked antivirus status and attempted targeted scans. |

## Investigation hypothesis

**What is a hypothesis?** A testable explanation for suspicious activity.

**Hypothesis:** A malicious résumé-themed archive exploited vulnerable WinRAR software to place malicious files and establish persistence on Stewart.

## Timeline of events

Original incident timestamps are UTC.

| Date / time | Event |
|---|---|
| Aug 15, 2025 – 20:30:45 | Suspicious RAR archive created in Downloads. |
| 20:31:11.105 | WinRAR 7.11.0 opened the archive. |
| 20:31:28.224 | Apparent résumé PDF created. |
| 20:31:28.329 | Malicious DLL created in Temp. |
| 20:31:28.355 | Malicious Startup shortcut created. |
| 20:36:25.602 | Suspicious Windows command shell activity recorded. |
| 20:36:26.573 | Sysmon Event ID 13 confirmed registry modification. |
| Dec 31, 2026 HST | Analyst verified evidence, contained Stewart and completed targeted eradication. |

Later registry-related process activity was also observed in June 2026 and January 2027 UTC. Its relationship to the original incident was not independently established.

## Selected evidence and indicators

**What are IOCs?** [Indicators of compromise](https://csrc.nist.gov/glossary/term/indicator_of_compromise) are digital clues that help defenders identify potential malicious activity.

**Example:** A verified malicious file hash can be searched across authorized endpoint telemetry to find other affected systems.

| Artifact | Size | VirusTotal reputation |
|---|---:|---:|
| eli-rosenfeld-cv2-copy-10.rar | 3,631,539 bytes | 40/63 |
| msedge.dll | 723,136 bytes | 50/63 |
| Updater.lnk | 2,034 bytes | 31/63 |

**Verified SHA-256 indicators**

- RAR archive: `107f3d1fe28b67397d21a6acca5b6b35def1aeb62a67bc10109bd73d567f9806`
- DLL: `e0cbe8f18315a2ee781de48565dc8a087a1564557c42c66067f65c267120c894`
- Startup shortcut: `4da20b8b16f006a6a745032165be68c42efef9709c8e133e39d4b6951cca5179`

VirusTotal detection counts reflect investigation-time results and may change.

### File-system and static analysis

**What is static analysis?** Examining a suspicious artifact without executing it.

**Example:** The analyst verified the archive, DLL and shortcut using file metadata, cryptographic hashes and reputation reports without opening or executing them.

Sysmon Event ID 11 linked all three extracted files to WinRAR process ID 4804. Event ID 13 confirmed a suspicious registry value pointing to a DLL in a temporary directory. The PDF's recorded hash conflicted with the independently verified RAR hash; its own reputation was not established.

## MITRE ATT&CK mapping

[View the SOC343 Navigator correlation and evidence status](../../threat-hunt/proactive-threat-hunt-correlation/soc-range/README.md#soc343-technique-mapping) · [Individual case layer](../../threat-hunt/proactive-threat-hunt-correlation/soc-range/layers/soc343.json).

**What is MITRE ATT&CK mapping?** Matching security evidence to standardized descriptions of attacker behavior.

**Example:** Opening a malicious archive is [User Execution: Malicious File (T1204.002)](https://attack.mitre.org/techniques/T1204/002/), which helps security teams recognize user-driven malware delivery.

| Technique | Evidence / assessment |
|---|---|
| T1566.001 – Spearphishing Attachment | Simulator-confirmed initial access; original email independently unverified. |
| T1204.002 – Malicious File | User opened the archive; accepted HTB execution answer. |
| T1059.003 – Windows Command Shell | Suspicious command execution recorded by Sysmon. |
| T1547.001 – Registry Run Keys / Startup Folder | Malicious shortcut created in the Startup folder. |
| T1112 – Modify Registry | Successful suspicious registry value modification confirmed. |
| T1546.015 – Component Object Model Hijacking | Registry evidence supports suspected COM-based persistence; DLL loading unconfirmed. |

CVE-2025-8088 is the vulnerability involved; exploitation is consistent with the evidence, but **User Execution** was the accepted playbook execution technique.

## Scope and impact

- **Confirmed:** One affected lab endpoint; malicious archive extraction, three malicious artifacts, persistence-related command activity and registry modification.
- **Containment:** Endpoint isolated and status verified.
- **Targeted eradication:** Archive and shortcut removed; original DLL path absent, no matching DLL returned during a Temp-directory search, and malicious registry value cleared. Defender real-time protection was disabled and automated quarantine was not recorded.
- **Not independently confirmed:** DLL loading, C2 communication, data theft, lateral movement, broader compromise or named threat actor attribution.
- **Root cause:** The malicious archive was opened using an affected WinRAR version. The playbook confirmed phishing as the initial access method, although original email evidence was not independently obtained.

## Incident response and recommended mitigation

**What is the 7-Step Incident Response process?** A structured approach to preparing for, identifying, analyzing, containing, removing, recovering from and learning from a security incident.

**Example:** The analyst validated the suspicious archive, isolated Stewart, removed identified malicious artifacts and recommended further recovery checks.

| Step / Phase | Action / status |
|---|---|
| Step 1 – Preparation | Reviewed the alert and established authorized lab access. |
| Step 2 – Identification | Verified the affected endpoint, vulnerable software and suspicious files. |
| Step 3 – Analysis | Correlated Sysmon and Log Management evidence; verified three file hashes and VirusTotal reputation. |
| Step 4 – Containment | **Completed:** Stewart isolated and containment status verified. |
| Step 5 – Eradication | **Completed for identified artifacts:** Removed archive and shortcut, verified original DLL path absent and cleared the malicious registry value. |
| Step 6 – Recovery | **Recommended:** Patch WinRAR, restore approved endpoint protection, conduct comprehensive scans and validate endpoint integrity before releasing containment. |
| Step 7 – Lessons learned | Improve attachment screening, patch management, endpoint monitoring and detection of unexpected Startup and registry changes. |

Additional mitigation: Search authorized endpoint records for the three verified hashes, update vulnerable WinRAR installations, review antivirus policy and investigate suspicious outbound activity.

## Disposition and handoff

**True Positive, Critical severity.** The final reopened simulator report recorded **100% success, score 40 and 4 minutes of recorded investigation time**, with all playbook answers correct.

Maintain containment pending comprehensive malware validation and approved recovery. Targeted eradication was verified; full recovery and external C2 communication were not confirmed.

## Commands used during the investigation

The following individual PowerShell and Windows commands were recorded during SOC343. Repeated checks are consolidated except where they demonstrate before-and-after verification. Commands are for the authorized HTB lab only; no malicious code or archives were executed by the analyst. Early log-coverage checks were performed on the previous lab VM and identified a connection mismatch. The correct Stewart VM was subsequently connected and its evidence verified.

### Evidence collection and analysis

**1. Verify the host** — Identify the connected computer.

```powershell
hostname
```

**2. Verify the user** — Confirm the session account.

```powershell
whoami
```

**3. Check the time** — Record the VM's investigation time.

```powershell
Get-Date
```

**4. Check the time zone** — Confirm UTC for accurate timeline correlation.

```powershell
Get-TimeZone
```

**5. Set the incident start time** — Translate the alert's UTC start time to the VM's local clock.

```powershell
$start = ([datetimeoffset]'2025-08-15T20:00:00Z').LocalDateTime
```

**6. Set the incident end time** — Limit the first event search to the relevant time window.

```powershell
$end = ([datetimeoffset]'2025-08-15T21:00:00Z').LocalDateTime
```

**7. Set the Sysmon log name** — Reuse the correct Windows event-log channel.

```powershell
$log = 'Microsoft-Windows-Sysmon/Operational'
```

**8. Search process events in the incident window** — Look for WinRAR or the alert's exact process identifier; this search initially returned no events on the wrong lab VM.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1
    StartTime=$start
    EndTime=$end
} | Where-Object {
    $_.Message -match 'WinRAR\.exe|a584806d-990f-689f-1002-000000006401'
} | Format-List TimeCreated,Id,Message
```

**9. Check log coverage** — Verify whether Sysmon is enabled and contains records.

```powershell
Get-WinEvent -ListLog $log | Select-Object LogName,IsEnabled,RecordCount
```

**10. Check the oldest record** — Identify the earliest available event.

```powershell
Get-WinEvent -LogName $log -Oldest -MaxEvents 1 | Select-Object TimeCreated,Id
```

**11. Check the newest record** — Identify the latest available event. A large date range does not prove continuous coverage.

```powershell
Get-WinEvent -LogName $log -MaxEvents 1 | Select-Object TimeCreated,Id
```

**12. Search without the incident time filter** — Troubleshoot missing records and check for the known file and process.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1,11
} | Where-Object {
    $_.Message -match 'a584806d-990f-689f-1002-000000006401|msedge\.dll|WinRAR\.exe'
} | Select-Object TimeCreated,Id,Message | Format-List
```

**13. Check the known DLL location** — The initial check on the previous VM returned False; after connecting to Stewart the correct artifact was recovered.

```powershell
Test-Path -LiteralPath 'C:\Users\LetsDefend\AppData\Local\Temp\msedge.dll'
```

**14. Set the DLL evidence path** — Store the exact path from the alert for subsequent read-only checks.

```powershell
$file = 'C:\Users\LetsDefend\AppData\Local\Temp\msedge.dll'
```

**15. Confirm whether the DLL exists** — On Stewart the initial check returned True.

```powershell
Test-Path -LiteralPath $file
```

**16. Inspect the DLL metadata** — Confirm file size and UTC timestamps; 723,136 bytes and creation at 20:31:28 UTC.

```powershell
Get-Item -LiteralPath $file |
    Select-Object Name,Length,FullName,CreationTimeUtc,LastWriteTimeUtc
```

**17. Verify the DLL's SHA-256** — Confirm the recovered file matches the alert.

```powershell
Get-FileHash -LiteralPath $file -Algorithm SHA256
```

**18. Correlate the file-creation events** — Review Sysmon Event ID 11 for the exact alert process identifier.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=11
} | Where-Object {
    $_.Message -match 'a584806d-990f-689f-1002-000000006401'
} | Format-List TimeCreated,Id,Message
```

**19. Correlate the original process** — Review Sysmon Event ID 1 to verify WinRAR version, archive opening and process identity.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1
} | Where-Object {
    $_.Message -match 'a584806d-990f-689f-1002-000000006401'
} | Format-List TimeCreated,Id,Message
```

**20. Set the recovered archive path** — Record the exact confirmed malicious archive location.

```powershell
$archive = 'C:\Users\LetsDefend\Downloads\eli-rosenfeld-cv2-copy-10.rar'
```

**21. Set the suspicious shortcut path** — Record the exact confirmed malicious Startup shortcut location.

```powershell
$shortcut = 'C:\Users\LetsDefend\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Updater.lnk'
```

**22. Inspect the archive and shortcut metadata** — Record their names, sizes and timestamps without launching either file.

```powershell
Get-Item -LiteralPath $archive,$shortcut |
    Select-Object Name,Length,CreationTimeUtc,LastWriteTimeUtc
```

**23. Calculate their SHA-256 hashes** — Correlate the two additional indicators with their existing VirusTotal reputation reports.

```powershell
Get-FileHash -LiteralPath $archive,$shortcut -Algorithm SHA256
```

**24. Search for DLL-load evidence** — Event ID 7 returned no records, so successful DLL loading remained unconfirmed.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=7
} | Where-Object {
    $_.Message -match 'msedge\.dll'
} | Format-List TimeCreated,Id,Message
```

**25. Search process events for suspicious file references** — Identify persistence-related process activity using existing telemetry.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1
} | Where-Object {
    $_.Message -match 'msedge\.dll|Updater\.lnk'
} | Format-List TimeCreated,Id,Message
```

**26. Check antivirus protection** — Defender was enabled, but real-time protection was disabled.

```powershell
Get-MpComputerStatus |
    Select-Object AntivirusEnabled,RealTimeProtectionEnabled
```

**27. Attempt a targeted scan of the DLL** — The scan returned 0x80070002; the original file path was no longer present.

```powershell
Start-MpScan -ScanType CustomScan -ScanPath 'C:\Users\LetsDefend\AppData\Local\Temp\msedge.dll'
```

**28. Attempt a targeted scan of the shortcut** — The scan returned without an error; this did not establish successful removal.

```powershell
Start-MpScan -ScanType CustomScan -ScanPath 'C:\Users\LetsDefend\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Updater.lnk'
```

**29. Review recorded Defender detections** — No detections were returned; automated quarantine was not verified.

```powershell
Get-MpThreatDetection |
    Format-List InitialDetectionTime,ThreatID,ActionSuccess,Resources
```

**30. Recheck shortcut presence** — Confirm whether remediation is still needed.

```powershell
Test-Path -LiteralPath $shortcut
```

**31. Recheck archive presence** — Confirm whether remediation is still needed.

```powershell
Test-Path -LiteralPath $archive
```

### Targeted eradication and verification

> **Important:** The following destructive actions were performed only on the identified, contained Stewart lab VM after evidence was preserved, paths were verified, and the analyst confirmed removal. Do not repeat these changes blindly in production. Full endpoint recovery and malware scanning remain recommended.

**32. Remove the confirmed malicious shortcut** — Targeted manual removal in the contained lab VM, after evidence collection and confirmation.

```powershell
Remove-Item -LiteralPath $shortcut -Confirm
```

**33. Remove the confirmed malicious archive** — Targeted manual removal in the contained lab VM, after evidence collection and confirmation.

```powershell
Remove-Item -LiteralPath $archive -Confirm
```

**34. Search for remaining DLL copies** — Read-only search of the relevant temporary directory. No matching files were returned.

```powershell
Get-ChildItem -LiteralPath 'C:\Users\LetsDefend\AppData\Local\Temp' -Filter 'msedge.dll' -File -Recurse -ErrorAction SilentlyContinue |
    Select-Object FullName,Length
```

**35. Verify the original DLL path is absent** — This returned False.

```powershell
Test-Path -LiteralPath $file
```

**36. Verify the shortcut is absent** — This returned False.

```powershell
Test-Path -LiteralPath $shortcut
```

**37. Verify the archive is absent** — This returned False.

```powershell
Test-Path -LiteralPath $archive
```

**38. Query the suspicious registry value** — Read-only query; the value referenced the suspicious DLL. Review and validate the affected key before remediation.

```powershell
reg query "HKCU\SOFTWARE\Classes\CLSID\{1299CF18-C4F5-4B6A-BB0F-2299F0398E27}\InprocServer32" /ve
```

**39. Clear the verified malicious default registry value** — Targeted removal of only the identified malicious value, not its entire registry branch, in the contained training VM. The analyst confirmed the action.

```powershell
reg delete "HKCU\SOFTWARE\Classes\CLSID\{1299CF18-C4F5-4B6A-BB0F-2299F0398E27}\InprocServer32" /ve
```

**40. Verify the registry value is cleared** — The result reported (value not set), confirming the targeted value was removed.

```powershell
reg query "HKCU\SOFTWARE\Classes\CLSID\{1299CF18-C4F5-4B6A-BB0F-2299F0398E27}\InprocServer32" /ve
```

## References

- [WinRAR 7.13 security advisory](https://www.win-rar.com/singlenewsview.html?L=1&cHash=a6132c395d8704b20ebf2985ce94aec5&tx_ttnews%5Btt_news%5D=283)
- [NIST NVD – CVE-2025-8088](https://nvd.nist.gov/vuln/detail/CVE-2025-8088)
- [ESET security research](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [SOC337 reporting format](../soc337-lazarus-phishing/incident-report.md)
- Evidence source: HTB SOC Range Event 321 final simulator report and analyst-verified lab records (summarized, not reproduced as raw logs).
