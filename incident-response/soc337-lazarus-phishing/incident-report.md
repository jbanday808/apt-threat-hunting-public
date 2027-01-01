# SOC337 – Recruitment-Themed Phishing Incident

[Incident response index](../README.md) · [Portfolio home](../../README.md) · [Incident report template](../../templates/incident-report.md)

> **Training environment:** Hack The Box (HTB) SOC Range / LetsDefend. This report describes a simulated incident, not a compromise of a production environment. No credentials, raw logs, malware samples or malware-execution commands are published. Indicators are defanged and the sender address and invitation token are redacted.

## Case details

| Field | Value |
|---|---|
| Alert / case ID | SOC337 / Event 315 |
| Lab alert title | Lazarus Phishing Campaign Detected (APT38) |
| Analyst | James Banday, Incident Responder |
| Severity | High |
| Category | Training and Exercises |
| Simulated incident window | March 6–7, 2025 |
| Investigation date | December 31, 2026 (HST) |
| Disposition | True Positive |
| Confirmed response | Email deleted; endpoint contained |
| Final simulator results (reopened investigation) | 100% success rate; score 25; reported investigation time 25 minutes |

## Overview – Who are Lazarus Group and APT38?

[Lazarus Group](https://attack.mitre.org/groups/G0032/) is a name used for North Korean state-linked cyber operations. [APT38](https://attack.mitre.org/groups/G0082/) is a related group tracked for financially motivated cyber operations, including attacks against banks and cryptocurrency businesses; reporting on the groups sometimes overlaps.

**Example:** SOC337 simulates a fake Coinbase job assessment intended to lure a recipient to a malicious website. The alert names Lazarus/APT38, but the lab evidence does not independently prove who conducted the attack.

## Incident response summary

**Summary:** On December 31, 2026 HST, the Cyber Threat Hunter investigated SOC337 using Email Security, Exchange, Windows Security logs, Sysmon, PowerShell and VirusTotal. Browser and endpoint evidence confirmed phishing link access, download activity and archive extraction. The archive’s hashes were verified, five files were identified, and VirusTotal flagged the archive as malicious (17/68 vendors). The phishing email was deleted, the endpoint isolated, and the alert classified as a True Positive. **CAT 7 – Malicious Logic (simulated training label).**

**What this means:** The recipient received and opened a deceptive recruitment message, and malicious files were subsequently present on the workstation. Isolation limited further exposure while the incident was investigated. Subsequent script execution, credential theft, driver installation, persistence and data exfiltration were not independently established.

**What is CAT 7 – Malicious Logic?** In the [DoD incident reporting framework (CJCSM 6510.01B, Table B-A-2)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf), Category 7 refers to unauthorized malicious software installation without remote interactive control of the affected system.

**Example:** In this exercise, a malicious archive was recovered and extracted. CAT 7 is an illustrative training label; actual malware installation and interactive compromise were not independently established, and the investigation itself remains Training and Exercises (CAT 0).

## The 5 Ws

| Question | Answer |
|---|---|
| Who | James Banday (Incident Responder); affected lab user Ellen. The alert identified a suspected Lazarus/APT38 campaign, not independently proven attribution. |
| What | Recruitment-themed phishing with confirmed link access, malicious archive staging and extraction. |
| When | March 6–7, 2025 in the simulation; investigation on December 31, 2026 HST. |
| Where | LetsDefend domain, Ellen's Windows 10 lab workstation (172.16.17.214). |
| Why | Validate the phishing detection, scope the impact, preserve evidence, contain the threat and recommend recovery actions. |

## Tools and evidence sources

| Tool | Purpose |
|---|---|
| HTB SOC Range Email Security | Reviewed email content, URL and delivery action; verified deletion. |
| Log Management / Exchange | Correlated SMTP source, recipient and sender; reviewed Windows Security Event ID 4688. |
| Endpoint Security | Reviewed browser, process, terminal and network activity; verified containment. |
| Windows PowerShell | Read-only file metadata, SHA-256 and MD5 calculation, extracted-file inventory and native event-log review. |
| Sysmon | Corroborated process creation under a common parent and logon context. |
| VirusTotal | Reviewed existing hash/domain reputation without uploading a malware sample. |

## Investigation hypothesis

**What is a hypothesis?** A possible explanation that an analyst tests using evidence.

**Hypothesis (example):** A fake Coinbase recruitment email may have led to malicious file downloads and archive extraction on Ellen's workstation.

## Timeline of events

| Date and time (2025 unless noted) | Event | Source / confidence |
|---|---|---|
| Mar 6, 04:15 | Phishing email delivered; device action allowed. | Email Security, confirmed |
| Mar 6, 07:15 | SMTP activity matched the sender, recipient and external source address. | Exchange, confirmed |
| Mar 7, 00:21:35 | Recipient visited the phishing invitation. | Browser history, confirmed |
| Mar 7, 00:23:39.541 UTC | curl.exe (PID 8080) initiated a download from the suspicious payload domain. | Sysmon Event 1; Windows Event 4688 corroboration |
| Mar 7, 00:25:00 (displayed) | Assessment-themed executable observed running as SYSTEM. | Endpoint Security; causal connection unverified |
| Mar 7, 00:25:04.500 UTC | curl.exe (PID 5124) initiated another download to the same archive path, from an S3 object. | Sysmon Event 1, confirmed process creation |
| Mar 7, 00:25:05 (displayed) | Recovered archive last-write timestamp. | File-system metadata, confirmed |
| Mar 7, 00:25:26.602 UTC | PowerShell.exe (PID 3592) initiated archive extraction. | Sysmon Event 1, confirmed process creation; extracted files corroborate extraction |
| Dec 31, 2026 (HST) | Analyst validated archive, file inventory and reputation; email deletion and endpoint isolation confirmed. | HTB final report and investigation evidence |

**Time handling:** Email Security and Exchange displayed times differing by three hours. Display time zones were not independently reconciled. Native Sysmon UTC records are explicitly labelled. Two download attempts targeted the same local path; the final recovered file's origin cannot be conclusively assigned to either source from process-creation events alone.

## Selected evidence and indicators

**What are indicators of compromise (IOCs)?** [IOCs](https://csrc.nist.gov/glossary/term/indicator_of_compromise) are digital clues that can help identify suspicious or malicious activity.

**Example:** The suspicious domain blockchainjobhub[.]com and the recovered archive's unique file hash can be searched in other authorized security records to identify possible related activity.

| Indicator | Observation |
|---|---|
| External SMTP source | 152[.]89[.]61[.]96 |
| Sender | Personal Gmail account (redacted for public documentation) |
| Phishing URL | hxxps://blockchainjobhub[.]com/invite/[redacted] |
| Payload URL | hxxps://api[.]drivercams[.]cloud/nvidia-al[.]update |
| Archive | nvidiaupdate.zip |
| Size | 26,338 bytes |
| SHA-256 | `e52118fc7fc9b14e5a8d9f61dfae8b140488ae6ec6f01f41d9e16782febad5f2` |
| MD5 | `6d153b76187f02bb670f2172fb704aae` |
| Archive reputation | 17/68 malicious detections at investigation time |
| Phishing-domain reputation | 14/92 malicious detections at investigation time |

VirusTotal counts reflect the time of review and are not historical verdicts for the simulated incident date. Shared cloud infrastructure should not be treated as malicious solely because an event references it.

### File-system and static analysis

**What is static analysis?** Examining a suspicious file's contents and characteristics without running it.

**Example:** Reading the recovered scripts as text revealed fake driver-update themes and conditional download logic without executing the scripts.

The existing archive and extracted directory were inspected without executing any files. Five components were identified: `gobatch.bat`, `minictadriver.cat`, `MiniCtaDriver.inf`, `MiniCtaDriver.sys` and `update.vbs`. The batch and VBScript files use NVIDIA driver-update language and conditional downloader logic, with unresolved parameters in the recovered text. No driver installation or downstream script execution was established.

#### What are the five extracted files?

**What is `gobatch.bat`?** A batch file is a list of instructions that Windows can run automatically.  
**Example:** It can automate a backup. In this case, it appeared to offer a driver update.

**What is `minictadriver.cat`?** A catalog file helps Windows check that driver files have not been altered.  
**Example:** A printer driver may include a catalog file to help Windows verify its files.

**What is `MiniCtaDriver.inf`?** An information file tells Windows how a driver should be installed.  
**Example:** It can tell Windows which files belong to a network adapter driver.

**What is `MiniCtaDriver.sys`?** A system driver file typically helps Windows communicate with hardware or another system component.  
**Example:** A graphics driver helps Windows use a graphics card.

**What is `update.vbs`?** A VBScript file contains instructions that automate Windows tasks.  
**Example:** It can display an update reminder. The recovered script appeared to offer a driver download.

**What this means:** All five files were found inside the suspicious archive. Their individual authenticity, installation and execution were not confirmed.

**References:** [Microsoft Windows commands and batch files](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands) · [Windows driver package components](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/components-of-a-driver-package) · [Windows Script Host and VBScript](https://learn.microsoft.com/en-us/windows/win32/com/using-com-objects-in-windows-script-host).

## MITRE ATT&CK mapping

**What is MITRE ATT&CK mapping?** It matches observed or suspected behavior to a common set of names and technique IDs, allowing security teams to compare investigations.

**Example:** A malicious link delivered by email maps to [T1566.002 – Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/).

[View the SOC337 Navigator correlation and evidence status](../../threat-hunt/proactive-threat-hunt-correlation/soc-range/README.md).

| Technique | Evidence / assessment |
|---|---|
| T1566.002 – Spearphishing Link | Delivered recruitment-themed message with a malicious link. |
| T1204.001 – Malicious Link | Browser history recorded user interaction. |
| T1059.001 – PowerShell | Native process-creation telemetry recorded archive extraction. |
| T1105 – Ingress Tool Transfer | Download activity and recovered malicious ZIP support payload staging. |
| T1140 – Deobfuscate/Decode Files or Information | Archive extraction and recovered contents. |
| T1036 – Masquerading | Suspected deceptive driver-update theme in the extracted scripts. |

Mapping documents observed behavior and assessed technique relationships; it does not establish that a named actor executed the activity.

## Scope and impact

- **Confirmed:** One lab endpoint; phishing delivery and link access, download-process activity, malicious archive on disk, five extracted components, email deletion and endpoint isolation.
- **Not independently confirmed:** Credentials stolen, persistence, driver installation, further execution, active command-and-control, lateral movement, data exfiltration, or actor attribution.
- **Root cause:** Initial exposure was a recruitment-themed message allowed by the email-security workflow. User interaction and subsequent activity were observed; the causal relationship between all processes and the full impact remain unverified.

## Incident response and recommended mitigation

**What is the 7-step incident response process?** A practical sequence for preparing, identifying, analyzing, containing, removing, recovering from and learning from a security incident; organizations may group these activities differently.

**Example:** Here, the analyst identified and investigated a phishing email, isolated the affected computer, and recommended cleanup and recovery after validating the evidence.

| Step / Phase | Action / status |
|---|---|
| Step 1 – Preparation | Reviewed the alert, established the authorized lab scope and identified relevant evidence sources. |
| Step 2 – Identification | Validated the alert and correlated email, network and endpoint evidence. |
| Step 3 – Analysis | Verified file metadata, hashes, reputation, process creation and extracted-file inventory. |
| Step 4 – Containment | **Completed:** Email deletion and endpoint isolation verified. |
| Step 5 – Eradication | **Recommended:** Preserve evidence, quarantine malicious artifacts, inspect unauthorized services/drivers and check for persistence. |
| Step 6 – Recovery | **Recommended:** Assess credential exposure, validate endpoint integrity and obtain approval before releasing containment. |
| Step 7 – Lessons Learned | Reputation supplements native telemetry and file verification; phishing links can lead to malicious downloads without attachments. |

Additional defensive controls:

- Block confirmed malicious domains, URLs and hashes through approved email, DNS, web and endpoint controls.
- Hunt for similar messages, matching hashes and correlated unusual browser/curl/PowerShell activity in authorized telemetry.
- Review authentication logs for suspicious access; rotate exposed credentials if justified.
- Strengthen phishing-resistant MFA, application controls, email filtering and endpoint monitoring.

## Disposition and handoff

**True Positive, High severity.** The final reopened simulator report recorded a 100% success rate, score 25, 25 minutes of recorded investigation time, and correct playbook answers. Email removal and endpoint isolation were verified. Maintain containment pending further forensic validation, scope-wide IOC review and an approved recovery decision. Attribution and final recovery were not independently established.

## Commands used during the investigation

The following individual commands were recorded during the SOC337 investigation. All are read-only evidence checks; no recovered scripts were executed. Repeated checks are consolidated. Run only against an authorized lab endpoint.

**1. Inspect the recovered archive** — Record the file's name, size, location and last modification time.

```powershell
Get-Item 'C:\Users\LetsDefend\nvidiaupdate.zip' | Select-Object Name,Length,FullName,LastWriteTime
```

**2. Calculate the SHA-256** — Verify the identity of the recovered archive.

```powershell
Get-FileHash 'C:\Users\LetsDefend\nvidiaupdate.zip' -Algorithm SHA256
```

**3. List extracted files** — Identify the five components without opening or executing them.

```powershell
Get-ChildItem 'C:\Users\LetsDefend\nvidiadrive' | Select-Object Name,Length,LastWriteTime
```

**4. Calculate the MD5** — Record a second file fingerprint for correlation.

```powershell
Get-FileHash 'C:\Users\LetsDefend\nvidiaupdate.zip' -Algorithm MD5
```

**5. Search Sysmon process creation** — Find process events mentioning the recovered archive.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} | Where-Object {$_.Message -match 'nvidiaupdate\.zip'} | Select-Object TimeCreated,Id,Message
```

**6. Expand the process event details** — Display the complete messages to review timestamps, process identities and parent relationships.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} | Where-Object {$_.Message -match 'nvidiaupdate\.zip'} | Format-List TimeCreated,Id,Message
```

**7. Read the VBScript as text** — Inspect the recovered script without executing it.

```powershell
Get-Content -LiteralPath 'C:\Users\LetsDefend\nvidiadrive\update.vbs'
```

**8. Read the batch script as text** — Review its intended behavior without executing it.

```powershell
Get-Content -LiteralPath 'C:\Users\LetsDefend\nvidiadrive\gobatch.bat'
```

## References

- [HTB SOC Range guide](https://help.hackthebox.com/en/articles/19011605-how-to-access-and-use-soc-range-on-htb-labs)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Incident report template](../../templates/incident-report.md)
- Evidence source: HTB SOC Range Event 315 final simulator report and analyst-verified lab records (summarized, not reproduced as raw logs).
