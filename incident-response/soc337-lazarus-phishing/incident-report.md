# SOC337 – Recruitment-Themed Phishing Incident

[Incident response index](../README.md) · [Portfolio home](../../README.md) · [Incident report template](../../templates/incident-report.md)

> **Training environment:** Hack The Box (HTB) SOC Range / LetsDefend. This report describes a simulated incident, not a compromise of a production environment. No credentials, raw logs, malware samples or executable commands are published. Indicators are defanged and the sender address and invitation token are redacted.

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

## Incident response summary

On December 31, 2026 (HST), I investigated a simulated phishing incident in HTB SOC Range. A message impersonating a Coinbase recruitment assessment was delivered to a Windows workstation user. The recipient opened the malicious invitation link, after which endpoint logs recorded file-download and archive-extraction activity. I validated the recovered archive's metadata and cryptographic hashes, obtained a malicious reputation result for the exact file, and identified five extracted components. Correlation across the email gateway, browser history, Windows Security logs, Sysmon, file-system evidence and VirusTotal supported a high-confidence True Positive determination. The phishing email was removed and the affected endpoint was successfully isolated.

**What this means:** The recipient received and opened a deceptive recruitment message, and malicious files were subsequently present on the workstation. Isolation limited further exposure while the incident was investigated. Subsequent script execution, credential theft, driver installation, persistence and data exfiltration were not independently established.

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

A malicious recruitment message induced the recipient to visit a phishing website, followed by suspicious download and archive-extraction activity. The investigation confirmed delivery, user interaction, process activity and malicious archive presence. Whether the phishing page directly caused every subsequent process and whether additional compromise occurred remain open questions.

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

The existing archive and extracted directory were inspected without executing any files. Five components were identified: `gobatch.bat`, `minictadriver.cat`, `MiniCtaDriver.inf`, `MiniCtaDriver.sys` and `update.vbs`. The batch and VBScript files use NVIDIA driver-update language and conditional downloader logic, with unresolved parameters in the recovered text. No driver installation or downstream script execution was established.

## MITRE ATT&CK mapping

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

| Phase | Action / status |
|---|---|
| Identification | Validated the alert and correlated email, network and endpoint evidence. |
| Analysis | Verified file metadata, hashes, reputation, process creation and extracted-file inventory. |
| Containment | **Completed:** email deletion and endpoint isolation verified. |
| Eradication | **Recommended:** preserve evidence, quarantine malicious artifacts, inspect unauthorized services/drivers and check for persistence. |
| Recovery | **Recommended:** assess credential exposure, validate endpoint integrity and obtain approval before releasing containment. |
| Lessons learned | Reputation is supporting evidence, not a substitute for native telemetry and file verification. Phishing links can lead to malicious payload staging without an attachment. |

Additional defensive controls:

- Block confirmed malicious domains, URLs and hashes through approved email, DNS, web and endpoint controls.
- Hunt for similar messages, matching hashes and correlated unusual browser/curl/PowerShell activity in authorized telemetry.
- Review authentication logs for suspicious access; rotate exposed credentials if justified.
- Strengthen phishing-resistant MFA, application controls, email filtering and endpoint monitoring.

## Disposition and handoff

**True Positive, High severity.** The final reopened simulator report recorded a 100% success rate, score 25, 25 minutes of recorded investigation time, and correct playbook answers. Email removal and endpoint isolation were verified. Maintain containment pending further forensic validation, scope-wide IOC review and an approved recovery decision. Attribution and final recovery were not independently established.

## References

- [HTB SOC Range guide](https://help.hackthebox.com/en/articles/19011605-how-to-access-and-use-soc-range-on-htb-labs)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Incident report template](../../templates/incident-report.md)
- Evidence source: HTB SOC Range Event 315 final simulator report and analyst-verified lab records (summarized, not reproduced as raw logs).
