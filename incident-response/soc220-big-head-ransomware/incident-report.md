# SOC220 – Big Head Ransomware (Analyst Investigation)

[Incident response index](../README.md) · [Portfolio home](../../README.md) · [Incident report template](../../templates/incident-report.md)

> **Training environment:** HTB SOC Range / LetsDefend. This report describes a simulated security incident, not a production compromise. Evidence is summarized. Lab-specific host, user, network, session and path identifiers are masked. No credentials, raw logs, malware samples, live malicious URLs or malware-execution instructions are published.

## Case details

| Field | Value |
|---|---|
| Alert / case ID | SOC220 / Alert 178 |
| Analyst | James Banday, Incident Responder |
| Incident type | Ransomware |
| Severity | Critical |
| Category | CAT 7 – Malicious Logic (scenario classification); CAT 0 – Training and Exercises (investigation context) |
| Affected endpoint | One Windows lab workstation (identifier redacted) |
| Simulated incident date | August 15, 2023 |
| Investigation date | January 1, 2027 (HST) |
| Disposition | True Positive |
| Confirmed response | Evidence staged and hashed; identified Startup folder artifacts absent after remediation |
| Final simulator results | 100% success rate (analyst-reported final result) |
| Recovery | Pending final scan verification |

## Overview – What is Big Head ransomware?

Big Head is a Windows ransomware family documented in 2023. Published research describes multiple variants and file-encryption and filename-renaming behavior. A ransom note may claim both encryption and data leakage; that claim is not proof that either occurred.

**Example:** An email impersonating a streaming service induced a user to download an archive. In the lab, endpoint telemetry confirmed subsequent extraction, executable launch and creation of malicious Startup artifacts.

## Incident response summary

**Summary:** On January 1, 2027 HST, the Cyber Threat Hunter investigated SOC220 using Email Security, Log Management, Sysmon, PowerShell, VirusTotal and Microsoft Defender. The evidence confirmed phishing delivery, malicious execution and Big Head ransomware activity. Evidence was preserved and hashed, identified Startup artifacts were removed, and the alert was classified Critical True Positive. **CAT 7 – Malicious Logic (incident classification).**

**What this means:** The user executed ransomware delivered through a phishing lure. Targeted eradication was verified; full scan results, complete recovery and data exfiltration remained unverified.

**What is CAT 7 – Malicious Logic?** In the [DoD incident reporting framework (CJCSM 6510.01B, Table B-A-2)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf), CAT 7 describes unauthorized malicious software installation without remote interactive control of the affected system.

**Example:** Big Head ransomware executed and created unauthorized Startup artifacts. CAT 7 classifies the incident behavior; this analyst investigation was conducted in the HTB SOC Range training environment (CAT 0 context). Interactive remote control was not independently verified.

## The 5 Ws

| Question | Answer |
|---|---|
| Who | James Banday, Incident Responder; affected lab user (redacted). Attacker identity unconfirmed. |
| What | Big Head ransomware activity involving a deceptive archive and malicious executable. |
| When | August 15, 2023; investigated January 1, 2027 HST. The SOC and endpoint displayed different time contexts; Sysmon UTC is used for the endpoint timeline. |
| Where | One Windows lab workstation; identifiers and private network details redacted. |
| Why | Confirm the alert, determine root cause and scope, preserve evidence, and verify remediation. The observed lure encouraged download and execution; the note demanded contact for file recovery. |

## Tools and evidence sources

| Tool | Purpose |
|---|---|
| HTB SOC Range Email Security | Confirmed phishing email, allowed delivery and download lure. |
| HTB SOC Range Log Management | Corroborated file-creation records and scoped observed endpoint activity. |
| HTB SOC Range Endpoint Security | Reviewed the alert and identified containment/remediation requirements. |
| Sysmon | Correlated native Events 1, 11 and 15 for process creation, file creation and named-stream evidence. |
| Windows Security log | Reviewed log coverage and an Event 1102 record; cause of log clearing not attributed. |
| PowerShell | Reviewed filenames and timestamps, exported evidence and calculated SHA-256 integrity hashes. |
| ID Ransomware | Two automated classification attempts returned unknown. |
| Microsoft Defender | Checked scan status and initiated a full scan; final result pending. |
| VirusTotal and published threat intelligence | Matched exact sample SHA-256 to Big Head research; screenshot shows 55/69 vendor detections. |

## Investigation hypothesis

**What is a hypothesis?** A testable explanation for suspicious activity.

**Hypothesis:** A fraudulent membership email caused the user to acquire and execute Big Head ransomware, which created additional malicious Startup components and altered filenames on the affected host.

**Assessment:** Supported by correlated email and endpoint telemetry. The evidence establishes malicious execution but does not independently prove the full impact claimed by the ransom note.

## Timeline of events

The email and alert times below are SOC display times, which must not be directly combined with the Sysmon UTC timeline without verifying the source timezone.

| Date / time | Event |
|---|---|
| Aug 15, 2023 – 03:15 (SOC display) | Phishing email delivered and allowed. |
| 03:20 (SOC display) | Critical ransomware alert dispatched. |
| Aug 15, 2023 – 06:18:09 UTC | Sysmon Event 15 recorded download-associated file stream and Internet-zone metadata. |
| 06:20:26 UTC | Sysmon Event 11 recorded extraction of the suspicious executable. |
| 06:20:29 UTC | Sysmon Event 1 confirmed executable launch via Windows Explorer; sample hash matched the alert. |
| 06:20:31–34 UTC | Sysmon Events 11 and 1 confirmed creation and execution of three malicious Startup components. |
| Jan 1, 2027 HST | Analyst correlated evidence, staged and hashed artifacts, verified the named Startup files were absent, and initiated a full scan. |

A Security Event 1102 indicated audit log clearing. Its cause and relationship to the original incident were not established. Do not treat chronological proximity alone as causation.

## Selected evidence and indicators

**What are IOCs?** [Indicators of compromise](https://csrc.nist.gov/glossary/term/indicator_of_compromise) help defenders identify potentially malicious activity.

**Example:** A verified file hash can be searched in authorized endpoint records as a detection lead.

| Artifact | Evidence |
|---|---|
| free-netflix.7z | Archive download and extraction context corroborated by Sysmon. |
| free-netflix.exe | Executable launch and exact SHA-256 match confirmed. |
| Three malicious Startup executables | File-creation and process records corroborated placement and execution. |
| Ransom note | Named the Big Head family; asserted encryption and leakage. |
| Base64-looking filenames | Renaming behavior corroborated; content encryption independently unverified. |

**Verified defensive file hashes**

| Artifact | MD5 |
|---|---|
| free-netflix.exe | `2a3e1126a556eaf2838e6e04103e2e7f` |
| free-netflix.7z | `a09f5d86edf8111dc997153fe81a7b55` |
| 1.exe | `c42ad981f786b6b883af345c19084d30` |
| archive.exe | `635610f9312fa71dee9c5b5812e42fb0` |
| Xarch.exe | `68974e2fce3960049f8398fe11b08619` |

- Executable SHA-256: `6d27c1b457a34ce9edfb4060d9e04eb44d021a7b03223ee72ca569c8c4215438`
- Archive SHA-256: `7d658c469955d144c65fea567dc7c4020ed9871b55eb906b3d2855d89946128e`

Network and email evidence was retained in the lab. Sender and download-host details remain redacted in the public report; the affected workstation address is victim context, not an attacker indicator. Broad shared cloud infrastructure should not be blocked based on a single observed object.

### File-system and static analysis

**What is static analysis?** Examining a suspicious artifact without executing it.

**Example:** The analyst reviewed file metadata, ransom-note text, recorded hashes and encoded filenames. No malware was executed by the analyst.

VirusTotal's December 29, 2026 analysis showed 55 of 69 security vendors flagging the alert SHA-256, and a Windows PE32 .NET executable of 13,153,792 bytes. The reputation service lists multiple names for the same hash, including `1.exe` and `free-netflix.exe`; attribute these by hash rather than conflating the separately observed Startup payload with the original sample. Automated ransom-note/file identification returned unknown in both attempts. The simulator graded the file-type identification question as No; the separately observed filename patterns still corroborate published research. Neither renamed filenames nor the note independently establish content encryption or data leakage.

## MITRE ATT&CK mapping

**What is MITRE ATT&CK mapping?** Matching observed security evidence to standardized descriptions of attacker behavior.

**Example:** A malicious executable launched by a user is consistent with [User Execution: Malicious File (T1204.002)](https://attack.mitre.org/techniques/T1204/002/).

| Technique | Evidence / assessment |
|---|---|
| T1566.002 – Spearphishing Link | Confirmed email containing a deceptive download link; correlated origin metadata. |
| T1204.002 – Malicious File | Confirmed execution through Windows Explorer. |
| T1547.001 – Registry Run Keys / Startup Folder | Confirmed Startup file placement and execution; persistence across reboot unverified. |
| T1486 – Data Encrypted for Impact | Candidate mapping supported by ransom note and filename changes; file contents were not independently verified. |

[SOC220 ATT&CK Navigator layer](../../threat-hunt/proactive-threat-hunt-correlation/soc-range/layers/soc220.json) · [Combined defensive correlation and automation](../../threat-hunt/proactive-threat-hunt-correlation/README.md) — three observed mappings and one assessed mapping. Scores measure mapped investigations, not confirmed impact.

## Scope and impact

- **Confirmed:** One affected lab workstation; phishing delivery, archive download and extraction, malicious execution, ransomware family identification and Startup artifact placement.
- **Containment:** Required by the playbook; successful isolation status was not independently documented.
- **Targeted eradication:** Identified Startup artifacts absent after remediation; endpoint-wide cleanliness unverified.
- **Not independently confirmed:** Complete file encryption, data exfiltration, C2 communication, lateral movement, broader compromise, successful recovery or named threat actor attribution.
- **Root cause:** Deceptive phishing link followed by user execution of the extracted file.

## Incident response and recommended mitigation

**What is the 7-Step Incident Response process?** A structured approach to preparing for, identifying, analyzing, containing, removing, recovering from and learning from a security incident.

| Step / Phase | Action / status |
|---|---|
| Step 1 – Preparation | Reviewed the alert, authorized scope, evidence sources and timestamp requirements. |
| Step 2 – Identification | Validated family via alert hash, ransom notes and corroborating filename evidence. |
| Step 3 – Analysis | Correlated email, Sysmon and Log Management records; established initial access and one confirmed infected device. |
| Step 4 – Containment | **Required:** Endpoint isolation and email containment were recommended; successful EDR isolation status not independently documented. |
| Step 5 – Eradication | **Verified at targeted location:** Startup folder empty following remediation. Four evidence files staged and hashed; off-host transfer unverified. |
| Step 6 – Recovery | **Pending:** Defender full scan initiated, final outcome not available. Require approved integrity validation and recovery before reconnecting. |
| Step 7 – Lessons learned | Improve email screening, approved application control, Startup monitoring, cross-source correlation and log retention. |

Additional mitigation: Search authorized endpoint records for verified file hashes; use validated email and download indicators for scope analysis. Preserve original evidence, investigate new findings and use an approved clean image if host integrity cannot be established.

## Disposition and handoff

**True Positive, Critical severity.** Final simulator result: **100% success**, as reported by the analyst.

Maintain containment pending approved recovery validation. The absence of identified Startup files does not establish full eradication. The ransom note's data-leakage claim remains unverified.

## Commands used during the investigation

[**Investigation commands and verification reference**](investigation-commands.md) — selected read-only PowerShell checks, evidence staging and scan validation. Lab-specific identifiers use placeholders.

## Troubleshooting errors and fixes

[**SOC220 troubleshooting guide**](troubleshooting.md) — classification limitations, time-window mismatch, evidence-manifest file lock, scan history and the simulator's file-type answer.

## Evidence screenshots (redacted)

Nine reviewed publication copies are included. See the [evidence inventory](screenshots/README.md) for captions, redaction scope and the distinction between observed evidence and unverified recovery.

### Figure 01 – VirusTotal reputation for the alert SHA-256: 55/69 vendors flagged the sample

![VirusTotal reputation for the alert SHA-256: 55/69 vendors flagged the sample; Windows .NET executable.](screenshots/01_virustotal_malware_details_redacted.png)

VirusTotal reputation for the alert SHA-256: 55/69 vendors flagged the sample; Windows .NET executable.

### Figure 02 – PowerShell inventory showing repeated ransom-note naming patterns and encoded archive/executable filenames

![PowerShell inventory showing repeated ransom-note naming patterns and encoded archive/executable filenames.](screenshots/02_suspicious_files_and_ransom_notes_redacted.png)

PowerShell inventory showing repeated ransom-note naming patterns and encoded archive/executable filenames.

### Figure 03 – PowerShell inventory of extensionless, Base64-looking filenames (unrelated filenames and path identifiers masked)

![PowerShell inventory of extensionless, Base64-looking filenames (unrelated filenames and path identifiers masked).](screenshots/03_big_head_encoded_filenames_redacted.png)

PowerShell inventory of extensionless, Base64-looking filenames (unrelated filenames and path identifiers masked).

### Figure 04 – Ransom note naming Big Head and claiming encryption and data leakage

![Ransom note naming Big Head and claiming encryption and data leakage; claim alone does not independently establish impact.](screenshots/04_big_head_ransom_note_documentation_redacted.png)

Ransom note naming Big Head and claiming encryption and data leakage; claim alone does not independently establish impact.

### Figure 05 – Allowed phishing message and delivery time

![Allowed phishing message and delivery time; sender, recipient, IP, lure body and URL masked.](screenshots/05_phishing_email_root_cause_redacted.png)

Allowed phishing message and delivery time; sender, recipient, IP, lure body and URL masked.

### Figure 06 – Oldest available Sysmon/Security records and encoded download filenames with file metadata

![Oldest available Sysmon/Security records and encoded download filenames with file metadata.](screenshots/06_root_cause_windows_event_log_investigation_redacted.png)

Oldest available Sysmon/Security records and encoded download filenames with file metadata.

### Figure 07 – Log Management results showing three matching file-creation events

![Log Management results showing three matching file-creation events; endpoint identifiers and paths masked.](screenshots/07_big_head_log_management_scope_search_redacted.png)

Log Management results showing three matching file-creation events; endpoint identifiers and paths masked.

### Figure 08 – Locally staged SHA-256 evidence manifest

![Locally staged SHA-256 evidence manifest; does not establish secure off-host transfer.](screenshots/08_big_head_evidence_sha256_manifest_redacted.png)

Locally staged SHA-256 evidence manifest; does not establish secure off-host transfer.

### Figure 09 – Empty Startup folder after targeted remediation

![Empty Startup folder after targeted remediation; does not establish endpoint-wide eradication.](screenshots/09_big_head_startup_eradication_redacted.png)

Empty Startup folder after targeted remediation; does not establish endpoint-wide eradication.

## References

- [Trend Micro – Tailing Big Head Ransomware's Variants, Tactics, and Impact](https://www.trendaisecurity.com/en-us/resources-insights/trendai-security-blog/tailing-big-head-ransomware-variants-tactics-and-impact)
- [Fortinet – Big Head ransomware](https://www.fortinet.com/blog/threat-research/fortiguard-labs-ransomware-roundup-big-head)
- [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [CISA StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [SOC343 reporting format](../soc343-winrar-zero-day/incident-report.md)
- Evidence source: HTB SOC Range Alert 178 final simulator report and analyst-reviewed lab records (summarized, not reproduced as raw logs).
