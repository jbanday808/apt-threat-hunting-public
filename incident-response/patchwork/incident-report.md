# TheHive-style hunt report: Patchwork / QuasarRAT

[Walkthrough](../../threat-hunt/patchwork/README.md) · [Proactive threat hunt](../../threat-hunt/patchwork/threat-hunt/README.md) · [Response guide](incident-response.md) · [Screenshot index](../../threat-hunt/patchwork/screenshots/README.md)

**Category:** [CAT 2 – User Level Intrusion](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52), simulated lab classification only. The historical category requires unauthorized non-privileged access, which was not confirmed. The authorized exercise remains CAT 0 in actual reporting context. No production incident or threat-actor attribution was established.

**Summary:** On December 26, 2026 HST, the Cyber Threat Hunter investigated a QuasarRAT-associated Windows file using Kali Linux, Ghidra, Noriben, Sysmon, YARA and Microsoft Defender. The verified sample matched one exact-sample YARA rule. Noriben recorded a process launch and related file activity; Defender reported severe backdoor-related artifacts and removal. All five static and 13 Windows evidence files passed integrity verification at collection. Defender confirmed a completed full scan with zero threats found after restoration. Seven targeted KQL searches returned no matches; 25,841 historical VM records predated the lab. **CAT 2 – User Level Intrusion (simulated training label); cloud hunt inconclusive.**

## The 5 Ws

- **Who:** Cyber Threat Hunter conducting authorized training; Patchwork attribution unverified.
- **What:** File identity, static structure, observed lab process launch, Defender detections, evidence integrity and cloud hunting.
- **When:** December 26, 2026 HST; local monitoring approximately 8:55 AM, subsequent Defender event 9:17 AM.
- **Where:** Isolated Kali and Windows 11 laboratory and authorized Microsoft Defender environment; private identifiers omitted.
- **Why:** Evaluate sample indicators and distinguish local observed activity from missing cloud telemetry.

## Evidence and limitations

| Check | Verified finding | Limitation |
|---|---|---|
| Identity | Exact SHA-256; 3,279,200 bytes; 45/68 VirusTotal | Not proof of Patchwork attribution |
| Strings/Ghidra | 5,978 extracted lines; 83 defined strings, six functions | Static clues do not establish capabilities executed |
| Monitoring | Process launch and CreateFile activity | Error dialog does not negate process launch; secondary bytes not verified |
| Defender | Severe backdoor records; later removal reported | Task execution and remote control unverified |
| Integrity | 5 static files, original YARA checksum, 13 Windows files verified | Later Task Scheduler export not found after restore |
| KQL | 25,841 historical VM records; seven zero-match searches | VM records ended before lab |
| Recovery | Three paths absent; no active threats or named task returned | Full scan completed at 11:11:13 AM HST; 1,596,106 files scanned, zero threats found; scoped verification only |

## Root Cause Analysis

**What is root cause analysis?** Identifying what allowed the event to occur, rather than just describing the resulting alert.

- **Immediate cause:** Authorized lab handling included clicking the suspicious Windows executable. This was not an external intrusion.
- **Observed effect:** Process start and related file activity were recorded. Defender reported backdoor and scheduled-task artifacts.
- **Evidence gap:** Offline endpoint telemetry was not available in XDR for the relevant lab period; separately preserved Task Scheduler log was not found at its restored path.
- **Corrective action:** Maintain isolation, preserve logs before reverting, use verified known-clean baseline and harmless monitoring exercises; document any missing evidence.

**Disposition:** Local evidence supports the observed process launch and Defender-reported artifact removal. Overall cloud hunt **INCONCLUSIVE**. No successful task action, external access, production compromise or threat-actor attribution confirmed.

**Next action:** Record the completed baseline scan, verify scoped post-scan security checks and review any trusted preserved log copies. Do not reconnect the suspect VM.

**Handoff:** “Exact sample identity and scoped local activity were documented; Defender reported removal. Historical cloud data did not include the lab window. No outside compromise or task execution confirmed.”

[Walkthrough](../../threat-hunt/patchwork/README.md) · [Response guide](incident-response.md) · [MITRE mapping](../../threat-hunt/patchwork/mitre-attack/README.md)
