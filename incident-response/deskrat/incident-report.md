# TheHive-style malware analysis report: DeskRAT

**What is a TheHive-style incident report?** A structured report that records the evidence, findings, limitations and next steps. For example, an analyst can state whether a file was identified and whether execution was confirmed. The format does not prove that a live TheHive system was used.

**Category:** [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a training label only. No production incident, incident severity or threat-actor attribution was confirmed.

**Summary:** On **December 24, 2026 HST (December 25 UTC)**, the Cyber Threat Hunter conducted static analysis of a DeskRAT-associated Windows shortcut using Kali Linux, 7-Zip, SHA-256, File, Strings, LNKInfo, ExifTool and VirusTotal. Analysis of **12 extracted string lines** and **five shortcut data blocks** corroborated the delivery characteristics. VirusTotal reported **33/62** file detections and **15/92** domain detections; all **six evidence files** passed integrity verification. No malware execution or production compromise was confirmed. The investigation was documented as **CAT 0: Training and Exercises**.

## The 5 Ws

- **Who:** Cyber Threat Hunter, conducting authorized lab analysis; no adversary identified locally.
- **What:** Examined one 2,011-byte DeskRAT-associated Windows shortcut using file verification, strings, metadata analysis and reputation checks.
- **When:** December 24, 2026 HST (December 25 UTC); static analysis and captured reputation checks.
- **Where:** Authorized Kali Linux lab; private identifiers omitted. Windows DFIR and dynamic analysis were not performed.
- **Why:** Verify the file, examine delivery characteristics and identify potential indicators of compromise without executing malware.

## Evidence and limitations

**How to read the results:** What was found describes verified evidence. What it means explains what the evidence supports and what remains uncertain.

| Check | What was found | What it means |
|---|---|---|
| File identity | One 2,011-byte LNK; archived member and copy matched the published SHA-256 `628b3b20833e443ca41ba96ed7d9dcb81fb9b1c57a2bee41caeac2cae0f2be14`. | Exact file identity only; compiled backdoor not obtained. |
| VirusTotal file | 33/62 vendor detections in the captured report. | Reputation may change; detection count does not prove execution. |
| Strings | 6 ASCII and 6 Unicode lines, 12 total. | Lines are not necessarily unique indicators. |
| LNKInfo | 5 shell items and 5 additional data blocks; diplomatic-themed description, PowerPoint icon, `mshta.exe`, remote-content reference and minimized window setting. | Static configuration does not prove runtime behavior. |
| ExifTool | Independently corroborated the principal shortcut metadata. | Embedded identifiers and timestamps do not establish attacker identity. |
| VirusTotal domain | 15/92 vendor detections for `starfishtech[.]social` in the captured report. | Historical DNS records do not prove a local network connection or malicious hosting. |
| Evidence integrity | 6/6 files passed SHA-256 verification; parsed copy matched the published LNK hash. | Integrity checks do not independently establish malicious behavior. |

See the [walkthrough and evidence figures](../../static-analysis/deskrat/README.md) and [screenshot index](../../malware/deskrat/screenshots/README.md) for the investigation sequence. No production response or remediation action was taken.

**Root Cause Analysis (RCA):** Not applicable to a confirmed production incident. The local lab identified a delivery shortcut and its static characteristics, not the initial access path or a successful backdoor execution.

**Disposition:** Static malware analysis completed. High confidence in the exact file identity and corroborated shortcut metadata. No backdoor execution, malicious installation, persistence, unauthorized access or data theft was confirmed. Confirmed local ATT&CK technique executions: none. See [MITRE ATT&CK mapping](../../malware/deskrat/mitre-attack/README.md).

**Next action:** Review existing authorized endpoint, email and network records for verified indicators. Escalate corroborated malicious activity through the approved response process; preserve evidence and do not execute the sample.

**Handoff:** “One verified DeskRAT-associated LNK; 33/62 file detections, 15/92 domain detections and six evidence files passed integrity checks. No local execution or compromise was confirmed.”

[Static analysis walkthrough](../../static-analysis/deskrat/README.md) · [Seven-step response guide](incident-response.md) · [Mitigation recommendations](incident-response.md) · [Screenshot index](../../malware/deskrat/screenshots/README.md)
