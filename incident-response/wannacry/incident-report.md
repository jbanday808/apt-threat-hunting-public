# TheHive-style malware analysis and forensic training report: WannaCry

**Category:** [CAT 3 – Unsuccessful Activity Attempt](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52) (simulated lab label only). This was authorized training, not a formal reportable intrusion.

**Defender case:** [Case ID 2](https://security.microsoft.com/casesv2/incident/2) | Incident ID 126 · Ransomware category · Closed · Benign Positive – Security Testing · Medium severity · 0 active alerts. Authorized portal access is required.

## Incident Response Summary

On December 25, 2026 HST, Microsoft Defender detected a WannaCry-associated file on one Windows training endpoint during authorized malware-analysis training. The case contained one Medium severity alert. The analyst verified the matching file hash, reported manual removal and confirmed completion of a full antivirus scan. The nine-page Defender report confirms that Case 2 (Incident 126) was classified **Benign Positive – Security Testing** at 10:11:51 PM HST and **Closed** at 10:39:27 PM HST, with the alert resolved and zero active alerts.

**Outcome:** Recorded case disposition: Benign Positive – Security Testing. The analyst verified 16 evidence files and recovered four files from a forensic training image using Kali Linux, Ghidra, Sysmon, Noriben, YARA and Autopsy. No successful ransomware execution, encryption or production compromise was confirmed. Defender quarantine was not verified, and four file evidence entries remained marked Active in the export; complete eradication remains unverified.

## Microsoft Defender case details – Supporting evidence

The nine-page Case 2 report exported December 29, 2026 at 7:00 PM HST confirms Microsoft Defender Case ID 2, Incident ID 126, the Ransomware category and closure as Benign Positive – Security Testing. The original screenshot and PDF are retained privately because both contain account or tenant-specific information.

| Case evidence | Recorded result |
|---|---|
| Affected assets | One Windows lab endpoint |
| Alert | One Medium severity Antivirus alert, resolved |
| Active alerts | 0/1 |
| File evidence entries | Four entries marked Malicious, with remediation status Active |
| MITRE ATT&CK tactics | None listed in the case report |
| Initial / latest recorded priority score | 49 / 61 (Medium priority) |
| Closing notes | Hash match, reported manual file deletion, no remaining known copies in checked locations, no active threats in the scoped check, completed full antivirus scan; quarantine not verified |
| Recorded classification | Benign Positive – Security Testing |

**Important distinction:** Although the alert was resolved and the case was closed, the exported evidence table still lists all four file evidence entries as Active. The status of each artifact was not independently reconciled. Manual removal of the known sample and a completed scan do not prove complete eradication.

## What is Attack Disruption?

Attack Disruption is a built-in Microsoft Defender XDR security feature that automatically takes protective action when available security signals indicate an active cyberattack with high confidence. The feature helps limit potential damage while security analysts investigate.

**Example:** If Defender detects behavior consistent with ransomware spreading from a workstation, it can automatically isolate the workstation from most network communication while maintaining required security-management connectivity. Isolation helps protect other computers from potential harm.

### How it works

1. **Detect:** Defender correlates related security warnings to identify a possible attack.
2. **Contain:** Defender can automatically isolate an affected computer or restrict a suspected compromised account.
3. **Investigate:** A security analyst reviews the alerts, available evidence and completed response actions.
4. **Recover:** An authorized security team verifies remediation and recovery before returning affected systems to normal operation.

**[Case 4 example](../defender-attack-disruption/incident-report.md):** Defender completed automatic isolation of the lab endpoint on December 29, 2026. Subsequent connection problems were consistent with isolation. The case was automatically resolved after both alerts were resolved; the exact detection trigger was not conclusively established.

**Case 2 context:** The WannaCry case was handled separately. The verified automatic isolation belongs to Case 4, not Case 2.

**Why It Matters:** Attack Disruption reduces the time between detection and containment and helps limit the possible spread of an attack. Automatic isolation does not prove compromise, and automatic case closure does not verify complete recovery.

**Reference:** [Microsoft Learn – Automatic attack disruption in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption).

## Timeline of events

All times use Hawaii Standard Time (HST, UTC−10).

| Date | Time | Event | Evidence |
|---|---|---|---|
| Dec 25, 2026 | 8:15 AM | First recorded alert and file evidence. | Case report. |
| Dec 25, 2026 | 8:34 AM | Two additional file evidence entries first recorded; duplicate name does not establish separate files. | Evidence table. |
| Dec 25, 2026 | 8:18 PM | Last recorded activity and fourth file evidence entry. | Case report. |
| Dec 25, 2026 | 8:18:02 PM | Defender created Case 2. | Activity log. |
| Dec 25, 2026 | 8:18:18 PM | Initial priority score set to 49. | Activity log. |
| Dec 25, 2026 | 8:18:52 PM | Priority score increased from 49 to 51. | Activity log. |
| Dec 25, 2026 | 8:19:50 PM | Priority score changed from 51 to 49. | Activity log. |
| Dec 25, 2026 | 8:29:25 PM | Priority score increased from 49 to 61. | Activity log. |
| Dec 25, 2026 | 8:57:36–9:30:34 PM | Full antivirus scan completed. | Previous documented scan record. |
| Dec 25, 2026 | 10:11:51 PM | Classification set to Benign Positive; determination set to Security Testing. | Activity log (two entries). |
| Dec 25, 2026 | 10:37:58 PM | Case assigned for investigation. | Activity log. |
| Dec 25, 2026 | 10:39:27 PM | Closing notes recorded and case status changed from New to Closed. | Activity log (two entries). |
| Dec 29, 2026 | 7:00 PM | Final report exported showing zero active alerts and four Active file evidence records. | Nine-page case report. |

**Timeline summary:** All 10 management activity entries are accounted for. The case closed 2 hours, 21 minutes and 25 seconds after creation; elapsed time is not analyst work time.

**Priority score example:** The last score of 61 falls within Microsoft's Medium priority range (15–85). Severity is also Medium for the single alert, but priority and severity are independent measures. A score of 61 is not a 61% probability of compromise. [Microsoft incident prioritization guidance](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases).

**Why It Matters:** A closed case and a resolved alert do not necessarily mean all evidence artifacts have been remediated. Compare case status, file remediation records and recovery evidence before reporting complete cleanup.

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

**Disposition:** Case closed as **Benign Positive – Security Testing**, reflecting the recorded authorized lab disposition. Four file evidence entries remained marked Active in the exported report; complete artifact remediation was not independently verified. CAT 3 remains an illustrative lab label. No local malicious ATT&CK technique execution was confirmed; see [the ATT&CK mapping](../../malware/wannacry/mitre-attack/README.md).

**Next action:** Preserve evidence and use a verified clean snapshot or fresh VM for future training.

[Complete walkthrough](../../malware/wannacry/README.md) · [Seven-step incident response](incident-response.md) · [Evidence figures](../../malware/wannacry/screenshots/README.md)
