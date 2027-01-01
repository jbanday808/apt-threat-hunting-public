# SOC343 – WinRAR Zero-Day Path Traversal Vulnerability (CVE-2025-8088)

[Incident response index](../README.md) · [Portfolio home](../../README.md) · [Incident report template](../../templates/incident-report.md)

> **Training environment:** HTB SOC Range / LetsDefend. This report describes a simulated security incident, not a production compromise. Evidence is summarized; no credentials, raw logs, malware samples, live malicious URLs or executable commands are published.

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

## References

- [WinRAR 7.13 security advisory](https://www.win-rar.com/singlenewsview.html?L=1&cHash=a6132c395d8704b20ebf2985ce94aec5&tx_ttnews%5Btt_news%5D=283)
- [NIST NVD – CVE-2025-8088](https://nvd.nist.gov/vuln/detail/CVE-2025-8088)
- [ESET security research](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [SOC337 reporting format](../soc337-lazarus-phishing/incident-report.md)
- Evidence source: HTB SOC Range Event 321 final simulator report and analyst-verified lab records (summarized, not reproduced as raw logs).
