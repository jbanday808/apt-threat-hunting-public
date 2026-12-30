# TheHive-style malware analysis and forensic training report: WannaCry

**Category:** [CAT 3 – Unsuccessful Activity Attempt](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52) (simulated lab label only). This was authorized training, not a formal reportable intrusion.

**Defender case:** [Case ID 2](https://security.microsoft.com/casesv2/incident/2) | Incident ID 126 · Ransomware category · Closed · Benign Positive · Medium severity · 0 active alerts. Authorized portal access is required.

**Summary:** On December 25, 2026 HST, the Cyber Threat Hunter analyzed `sghvvx2mz.exe`, a WannaCry-associated 64-bit Windows DLL. Using Kali Linux, Ghidra, Sysmon, Noriben, YARA and Autopsy, the analyst verified 16 evidence files and recovered four training-image files. Microsoft Defender confirmed the matching malicious file. The analyst reported manual removal, verified completion of a full antivirus scan and closed the case. No successful ransomware execution, encryption or production compromise was confirmed.

## Microsoft Defender case details – Supporting evidence

The December 25 case details screenshot confirms Case ID 2, Incident ID 126 and the Ransomware category. Saved closing notes document the matching file hash, manual file removal, checks for remaining known copies and active threats, and a completed antivirus scan. The raw screenshot is retained privately because it contains an account identifier.

| Event | Date and time (HST) |
|---|---|
| First recorded activity | Dec 25, 2026, 8:15 AM |
| Last recorded activity | Dec 25, 2026, 8:18 PM |
| Case created | Dec 25, 2026, 8:18 PM |
| Case last updated | Dec 25, 2026, 10:39 PM |

**Evidence limitation:** Last updated time is not necessarily the exact closure time. Ransomware detection does not establish ransomware execution, encryption or compromise.

## The 5 Ws

- **Who:** Cyber Threat Hunter conducting authorized lab training.
- **What:** WannaCry file analysis, reverse engineering, Windows monitoring, detection engineering and digital forensics.
- **When:** December 25, 2026 HST.
- **Where:** Authorized Kali Linux and Windows 11 lab environments.
- **Why:** Determine the file's identity, investigate the alert and verify the response.

## Evidence and limitations

| Check | What was found | What it means |
|---|---|---|
| File verification | Matching SHA-256 across the archive, Kali and Windows copies; 75,776-byte 64-bit DLL. | The same file was examined on both systems. |
| Reputation | MalwareBazaar: 15 detections; VirusTotal: 41/64 initially and 48/63 in Defender. | Multiple security tools identified the file as malicious; this does not prove execution. |
| Static analysis and Ghidra | 241 extracted text lines, 173 defined strings and 195 function entries. | Reviewed the file without running it; Ghidra import warnings limited the assessment. |
| Windows monitoring | Reported compatibility error; four legitimate SCP/SSH process records, no matching hash in the scoped process/library-load query; two Noriben captures. | No successful execution confirmed. Recent Sysmon file-creation coverage was missing. |
| Defender detection | Ransom:Win32/WannaCrypt!pz; one medium-severity alert and matching SHA-256. | Defender identified the same malicious file, but successful execution or automatic blocking was not established. |
| Removal and recovery | Manual deletion reported; known file location absent; no active threats returned by the scoped check. Full scan completed 8:57:36–9:30:34 PM HST. | Known file removal and scan completion were reviewed; automatic quarantine and complete VM cleanliness were not established. |
| Detection engineering | YARA matched the sample's four selected strings; no match on one harmless control. | The rule worked for the two tested files; broader accuracy remains untested. |
| Digital forensics | 16/16 Kali and Windows evidence files verified; 4/4 files recovered intact from a constructed 32 MiB EXT4 training image. | Evidence integrity was verified; the image was created for training, not acquired from an infected computer. |
| Network | No authenticated WannaCry packet capture located. | Network behavior was not assessed. |

[Defender follow-up and Figures 48–56](../../dynamic-analysis/wannacry/README.md#follow-up--defender-xdr-detection-and-case-closure) · [All evidence figures](../../malware/wannacry/screenshots/README.md)

## Root Cause Analysis (RCA)

![Diagram 03: Root Cause Analysis – WannaCry authorized lab investigation](../../malware/wannacry/diagrams/wannacry-root-cause-analysis.png)

**Diagram 03:** The authorized file transfer, unsuccessful launch and investigation outcome.

| Area | Finding |
|---|---|
| Initial exposure | Authorized SCP transfer of the sample, not an attacker intrusion. |
| Cause of unsuccessful launch | The file was named `.exe` but was actually a DLL (a supporting file normally used by another application). Windows displayed a compatibility error. The exact reason was not independently confirmed. |
| Impact | No confirmed ransomware execution, encryption, spread or production compromise. |
| Historical vulnerability | WannaCry historically exploited unpatched Windows SMB systems (MS17-010); exploitation was not established in this lab. |

**Disposition:** Case closed as **Benign Positive**, reflecting authorized security testing. CAT 3 remains an illustrative lab label. No local malicious ATT&CK technique execution was confirmed; see [the ATT&CK mapping](../../malware/wannacry/mitre-attack/README.md).

**Next action:** Preserve evidence and use a verified clean snapshot or fresh VM for future training.

[Complete walkthrough](../../malware/wannacry/README.md) · [Seven-step incident response](incident-response.md) · [Evidence figures](../../malware/wannacry/screenshots/README.md)
