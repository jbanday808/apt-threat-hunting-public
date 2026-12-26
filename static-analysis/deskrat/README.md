# DeskRAT | Static malware analysis of a Windows shortcut

**Author:** James Banday · **Date:** December 24, 2026 HST (December 25 UTC) · **Status:** Completed static lab analysis; no runtime or production compromise confirmed.

## Overview of Static Malware Analysis

**What is static malware analysis?** Static malware analysis is the examination of a suspicious file without running it. For example, an analyst can compare its file type, readable text and digital fingerprint with a security report. These clues support identification, not proof that the file executed.

## Tools and software used

| Tool or software | What it does | How it was used |
|---|---|---|
| VMware / Kali Linux | Provides an isolated analysis environment. | Prepared the authorized lab. |
| 7-Zip / Unzip | Reads archived files without running them. | Reviewed the stored shortcut evidence. |
| SHA-256 | Creates a digital fingerprint. | Verified file identity and all six evidence files. |
| File | Identifies a file's actual format. | Confirmed that the artifact was a Windows shortcut. |
| Strings | Extracts readable text. | Collected six ASCII and six Unicode lines. |
| LNKInfo 20240423 | Examines Windows shortcut information. | Reviewed the shortcut structure and recorded fields. |
| ExifTool 13.55 | Reads file metadata. | Independently checked the principal shortcut fields. |
| VirusTotal | Displays existing security-vendor reputation reports. | Recorded the 33/62 file and 15/92 domain detections. |
| MalwareBazaar / BGD e-GOV CIRT | Provides sample information and published threat context. | Compared file identity and campaign reporting. |
| MITRE ATT&CK | Categorizes attacker behaviors. | Mapped relevant static clues, not local execution. |
| TheHive-style analysis report | Organizes findings and limitations. | Documented the lab outcome; no live TheHive deployment. |

Ghidra was updated during setup but not used for reverse engineering; the sample is a shortcut, not compiled code. Windows DFIR was skipped.

## 1. Understanding the Threat

### What is DeskRAT?

DeskRAT is a remote-access trojan (RAT), a type of malicious software that can give someone unauthorized access to a computer from another location. For example, an attacker may be able to view files or collect information without the computer owner's permission. Unlike legitimate remote support software, a RAT can be used to access a computer without authorization. On December 23, 2026, BGD e-GOV CIRT reported a government-themed phishing campaign involving a DeskRAT-like Windows backdoor written in Go.

The file analyzed in this case was a delivery shortcut, not the backdoor itself.

### Reported DeskRAT malware execution flow

![Diagram 01: Reported DeskRAT malware execution flow in two landscape rows](../../malware/deskrat/diagrams/deskrat-execution-flow.svg)

**Diagram 01 – Reported execution chain:** A simplified start-to-finish view of the campaign described by BGD e-GOV CIRT. It shows the potential progression from a phishing lure to unauthorized access. The local analysis verified the shortcut's identity, target, icon and remote-content reference only. No shortcut execution or backdoor activity was observed in the lab.

### Completed static analysis workflow

```mermaid
flowchart LR
    A1["1. Verify file<br/>Match its digital fingerprint"] --> A2["2. Examine strings<br/>Review readable text"]
    A2 --> A3["3. Parse metadata<br/>Identify target, icon and settings"]
    A3 --> A4["4. Validate evidence<br/>Compare findings and verify integrity"]
    classDef verified fill:#e1f5ec,stroke:#047857,color:#064e3b,stroke-width:1.5px
    class A1,A2,A3,A4 verified
```

**Diagram 02 – Completed investigation:** The analyst examined the verified Windows shortcut using read-only static analysis, without running the malware.

See the [CIRT advisory](https://www.cirt.gov.bd/advisories/targeted-campaign-using-govt-lures-bd).

## 2. Static Malware Analysis Objective

**Analysis objective:** Verify the DeskRAT-associated shortcut, examine its metadata and identify potential indicators of compromise without executing the malware.

### Prepare the tools and scope

1. Start from a clean, authorized Kali VM; install analysis tools before introducing any sample.
2. Disable networking, clipboard sharing, drag-and-drop and shared folders.
3. Prepare a clean snapshot.
4. Use only an authorized offline evidence archive. Never open the shortcut, execute the sample or contact embedded network destinations.
5. Keep original evidence private and use sanitized screenshots for public documentation.

```bash
command -v 7z unzip file strings sha256sum lnkinfo exiftool
```

**Purpose:** Identifies the installed analysis tools. If a tool is missing, prepare it in a clean VM before introducing malware.

![Figure 01: VM snapshot preparation](../../malware/deskrat/screenshots/01_snapshot_vm.png)

*Figure 01: Shows the planned recovery point for the analysis VM.*

## 3. Create the investigation folders and identify the sample

**What is an investigation workspace?** A separate collection of folders for original material, working evidence and reports. For example, keeping the verified original separate from generated text reports makes it easier to preserve evidence.

```bash
mkdir -p ~/Malware-Analysis/DeskRAT/{original,evidence,screenshots,reports}
```

**Purpose:** Creates separate folders for the archive, evidence and reports.

```bash
cd ~/Malware-Analysis/DeskRAT
```

**Purpose:** Opens the investigation directory.

![Figure 02: Investigation folders](../../malware/deskrat/screenshots/02_investigation_folders.png)

*Figure 02: Shows separate folders for the original file, evidence and reports.*

### Sample information

| Field | Value |
|---|---|
| Published filename | Diplomatic Note 7066 and Delegation Info.lnk |
| File type | Windows shortcut (LNK) |
| Size | 2,011 bytes |
| MalwareBazaar first seen | December 17, 2026 UTC |
| SHA-256 (LNK member, not ZIP) | `628b3b20833e443ca41ba96ed7d9dcb81fb9b1c57a2bee41caeac2cae0f2be14` |

[MalwareBazaar sample metadata](https://bazaar.abuse.ch/sample/628b3b20833e443ca41ba96ed7d9dcb81fb9b1c57a2bee41caeac2cae0f2be14/)

![Figure 03: MalwareBazaar sample metadata](../../malware/deskrat/screenshots/03_malwarebazaar_metadata.png)

*Figure 03: Shows the published hash, filename, size and family label.*

Use the already obtained, approved archive `original/DeskRAT_delivery_lnk.zip`. Analysts without a sample can follow the documented results without downloading malware.

```bash
ls -lh original/
```

**Purpose:** Lists the preserved archive.

```bash
unzip -l original/DeskRAT_delivery_lnk.zip
```

**Purpose:** Lists the archived file and size without executing it.

**Finding:** The archive contained exactly one 2,011-byte LNK. Stop if the expected member is missing or unexpected files are present.

![Figure 04: Archive location](../../malware/deskrat/screenshots/04_archive_contents.png)

*Figure 04: Shows the ZIP preserved in the original folder.*

## 4. Verify the SHA-256 and actual file type

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file. For example, an analyst can compare a known fingerprint with a working copy to check whether its contents changed. Matching fingerprints provide strong evidence of identical content.

**What is a Windows shortcut (.LNK)?** A shortcut is a small file that Windows uses to refer to an application, document or other item. For example, an ordinary desktop shortcut may point to a text editor. This investigation examined shortcut information only; it did not open the shortcut.

```bash
set -o pipefail
```

**Purpose:** Makes a failed archive-reading command visible as a pipeline error in Bash or Zsh.

```bash
7z x -so original/DeskRAT_delivery_lnk.zip | sha256sum
```

**Purpose:** Calculates the archived member's digital fingerprint without launching it. Compare with the published LNK hash, not the ZIP hash.

**Finding:** Exact SHA-256 match. Confirm the command completed without errors; stop if the hash differs.

![Figure 05: LNK hash verification](../../malware/deskrat/screenshots/05_lnk_hash_verification.png)

*Figure 05: Confirms the archived file matches the published fingerprint.*

```bash
7z x -so original/DeskRAT_delivery_lnk.zip | file -
```

**Purpose:** Identifies the real file format based on its contents.

**Finding:** Windows shortcut with a description, command arguments, PowerPoint icon and a reference to `mshta.exe`. The 36,864-byte header value is target-file metadata, not the actual 2,011-byte shortcut size.

![Figure 06: Actual file format](../../malware/deskrat/screenshots/06_lnk_file_type.png)

*Figure 06: Confirms a Windows shortcut rather than a backdoor executable.*

## 5. Check existing VirusTotal file reputation

**What is VirusTotal?** VirusTotal displays existing results from security vendors and file-analysis services. For example, a search by a file's fingerprint can show how many engines flagged the file. A detection count does not prove that the file ran.

On a separate clean device, search the published SHA-256 using [VirusTotal](https://www.virustotal.com/gui/file/628b3b20833e443ca41ba96ed7d9dcb81fb9b1c57a2bee41caeac2cae0f2be14). Do not upload the sample or visit any embedded destinations.

**What to look for:** Matching SHA-256, actual file format, detections and available shortcut details.

**Finding:** 33 of 62 vendors flagged the sample. The actual format was LNK even though an alternate name ended in .exe. The report also identified the shortcut's target, PowerPoint icon and minimized window setting. Reputation supports triage, not proof of execution.

![Figure 07: VirusTotal file reputation](../../malware/deskrat/screenshots/07_virustotal_detection.png)

*Figure 07: Shows 33 of 62 vendor detections for the verified file.*

![Figure 08: VirusTotal LNK metadata](../../malware/deskrat/screenshots/08_virustotal_lnk_metadata.png)

*Figure 08: Shows the target application, icon and window setting.*

## 6. Collect and review readable strings

**What are strings?** Strings are readable pieces of text stored inside a file. For example, a file may contain a filename, message or website address. These are investigative clues, not proof that the file was opened or contacted a website.

```bash
7z x -so original/DeskRAT_delivery_lnk.zip | strings -a -n 6 > evidence/lnk_ascii.txt
```

**Purpose:** Extracts readable ASCII text of six characters or longer.

```bash
7z x -so original/DeskRAT_delivery_lnk.zip | strings -a -el -n 6 > evidence/lnk_unicode.txt
```

**Purpose:** Extracts readable Windows Unicode text.

```bash
wc -l evidence/lnk_ascii.txt evidence/lnk_unicode.txt
```

**Purpose:** Counts the extracted lines in each report.

**Finding:** 6 ASCII lines and 6 Unicode lines, 12 total (not 12 unique indicators).

![Figure 09: String collection counts](../../malware/deskrat/screenshots/09_lnk_strings_collection.png)

*Figure 09: Shows six ASCII and six Unicode lines.*

```bash
cat evidence/lnk_ascii.txt
```

**Purpose:** Displays the ASCII report for offline inspection.

![Figure 10: ASCII strings](../../malware/deskrat/screenshots/10_ascii_strings.png)

*Figure 10: Shows readable target application and icon references.*

```bash
cat evidence/lnk_unicode.txt
```

**Purpose:** Displays the Unicode report for offline inspection.

![Figure 11: Unicode strings](../../malware/deskrat/screenshots/11_unicode_strings.png)

*Figure 11: Shows the diplomatic-themed description and shortcut details.*

**What to look for:** The target application, file paths, document-themed description, icon and delivery-related indicators. Treat text as evidence only; never run copied commands or open embedded destinations. Strings may combine fields, so validate the findings using structured metadata parsers.

```bash
sha256sum evidence/lnk_ascii.txt evidence/lnk_unicode.txt > evidence/strings.sha256
```

**Purpose:** Records fingerprints for both string reports.

```bash
sha256sum -c evidence/strings.sha256
```

**Purpose:** Verifies the two preserved reports.

**Finding:** Both reports returned OK.

![Figure 12: String report integrity](../../malware/deskrat/screenshots/12_evidence_integrity.png)

*Figure 12: Verifies both text evidence reports.*

## 7. Parse the shortcut metadata using LNKInfo

**What is file metadata?** Metadata is information describing a file and its structure. For example, a shortcut can store a description, icon and the name of the item it refers to. Examining metadata can identify suspicious characteristics without running the file.

```bash
7z x -so original/DeskRAT_delivery_lnk.zip | sha256sum
```

**Purpose:** Rechecks the archived LNK fingerprint after the initial static review.

**Finding:** Exact match.

![Figure 13: Archived member final verification](../../malware/deskrat/screenshots/13_final_sample_verification.png)

*Figure 13: Reconfirms the original shortcut fingerprint.*

```bash
7z x -so original/DeskRAT_delivery_lnk.zip > evidence/DeskRAT_delivery.lnk.bin
```

**Purpose:** Creates a passive analysis copy under a neutral extension without opening the shortcut.

```bash
sha256sum evidence/DeskRAT_delivery.lnk.bin
```

**Purpose:** Checks the analysis copy against the published hash.

```bash
lnkinfo evidence/DeskRAT_delivery.lnk.bin > evidence/lnk_metadata.txt
```

**Purpose:** Saves the full structured shortcut metadata.

**What to look for:** Target application, description, icon, arguments, timestamps and window settings. Preserve the full report offline; mask embedded identifiers and defang network indicators before sharing screenshots.

**Finding:** LNKInfo identified five shell items, five additional data blocks, an `mshta.exe` target, diplomatic-themed description, remote-content reference, PowerPoint icon and minimized-without-activation setting.

![Figure 14: LNKInfo metadata](../../malware/deskrat/screenshots/14_lnkinfo_metadata.png)

*Figure 14: Shows the target, disguise, remote-content reference and window setting.*

## 8. Independently verify metadata using ExifTool

**What is independent verification?** Independent verification means checking the same finding with a separate method. For example, comparing the shortcut fields shown by LNKInfo and ExifTool can increase confidence in the file metadata. It does not verify runtime behavior.

```bash
exiftool -G1 -s evidence/DeskRAT_delivery.lnk.bin > evidence/exiftool_lnk_metadata.txt
```

**Purpose:** Saves an independent shortcut metadata report.

```bash
exiftool -s -FileType -FileSize -LocalBasePath -Description -IconFileName -RunWindow evidence/DeskRAT_delivery.lnk.bin
```

**Purpose:** Displays the most useful fields without the raw remote URL.

**Finding:** ExifTool corroborated the LNK format, target, description, icon, window setting and remote-content reference in the full report. No runtime activity was assessed.

![Figure 15: ExifTool metadata verification](../../malware/deskrat/screenshots/15_exiftool_metadata.png)

*Figure 15: Independently confirms the shortcut and its principal fields.*

## 9. Preserve and verify forensic evidence

**What is evidence integrity?** Evidence integrity means checking that the material being examined was not altered. For example, matching a report's current fingerprint to its recorded fingerprint helps verify that it remained unchanged.

```bash
sha256sum original/DeskRAT_delivery_lnk.zip evidence/DeskRAT_delivery.lnk.bin evidence/lnk_ascii.txt evidence/lnk_unicode.txt evidence/lnk_metadata.txt evidence/exiftool_lnk_metadata.txt > evidence/analysis.sha256
```

**Purpose:** Records fingerprints for all six evidence files.

```bash
sha256sum -c evidence/analysis.sha256
```

**Purpose:** Verifies all recorded fingerprints.

**Finding:** Six of six evidence files returned OK.

![Figure 16: Final evidence integrity](../../malware/deskrat/screenshots/16_final_evidence_integrity.png)

*Figure 16: Confirms all six evidence files passed verification.*

```bash
sha256sum evidence/DeskRAT_delivery.lnk.bin
```

**Purpose:** Confirms both tools examined the same verified shortcut.

**Finding:** Exact match with the published LNK SHA-256.

![Figure 17: Analysis copy verification](../../malware/deskrat/screenshots/17_analysis_copy_verification.png)

*Figure 17: Confirms both parsers examined the same published artifact.*

## 10. Determine the analysis outcome

**How to read the results:** What was found describes verified evidence. What it means explains what the evidence supports and what remains uncertain.

Review the verified findings against the [analysis objective](#2-static-malware-analysis-objective).

| Evidence | Finding |
|---|---|
| File identity | One 2,011-byte shortcut; exact SHA-256 match. |
| File reputation | 33/62 vendor detections in the captured report. |
| String collection | 12 extracted lines: six ASCII and six Unicode. |
| Shortcut metadata | Five shell items and five data blocks; LNKInfo and ExifTool corroborate principal fields. |
| Target and disguise | `mshta.exe`, a diplomatic-themed description and a PowerPoint icon. |
| Delivery-related indicator | `starfishtech[.]social`; 15/92 vendor detections in the captured domain report. |
| Evidence integrity | Six of six files verified; parsed copy matched the published hash. |

![Figure 18: VirusTotal domain reputation](../../malware/deskrat/screenshots/18_virustotal_domain_reputation.png)

*Figure 18: Shows 15 of 92 vendor detections; does not prove a connection occurred.*

**Final determination: Static analysis completed.** The verified LNK matches the published DeskRAT-associated delivery artifact. The reference to remote content was corroborated by two metadata parsers. Historical DNS records in a reputation report do not prove a local network connection or malicious hosting. No backdoor execution, malicious installation, data theft or production compromise was confirmed.

## 11. Apply the appropriate response

See the [seven-step incident response](../../incident-response/deskrat/incident-response.md) and [MITRE ATT&CK mapping](../../malware/deskrat/mitre-attack/README.md) for recommended actions.

- Use the verified indicators to review existing, authorized endpoint and network records.
- If corroborated evidence confirms a real incident, follow the approved response process and coordinate containment and remediation.
- Do not isolate or reimage systems without supporting evidence and authorization.
- If activity remains unconfirmed, document the scoped result, limitations and recommended monitoring.

No incident response or Windows DFIR actions were performed in the static lab.

## 12. Document and hand off

- Record the date, scope, sample fingerprint, tool results, evidence counts and limitations.
- Preserve the original archive, analysis copy and text reports offline.
- Report what was confirmed and what was not assessed. Do not execute malware to create evidence.
- Classification: [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) is a training label, not a confirmed production incident. Windows DFIR was not performed.

[Analysis report](../../incident-response/deskrat/incident-report.md) · [Seven-step incident response](../../incident-response/deskrat/incident-response.md) · [MITRE ATT&CK mapping](../../malware/deskrat/mitre-attack/README.md) · [All 18 screenshots](../../malware/deskrat/screenshots/README.md) · [Troubleshooting, errors and fixes](../../malware/deskrat/troubleshooting/README.md) · [Malware Analysis index](../../malware/README.md)

Public figures are numbered, privacy-redacted copies. The analyst's Kali username and hostname are masked wherever visible. Original evidence remains private.

## References

### Threat intelligence and sample metadata

- [BGD e-GOV CIRT: DeskRAT advisory](https://www.cirt.gov.bd/advisories/targeted-campaign-using-govt-lures-bd) — reported campaign, delivery chain and defensive guidance.
- [MalwareBazaar: LNK metadata](https://bazaar.abuse.ch/sample/628b3b20833e443ca41ba96ed7d9dcb81fb9b1c57a2bee41caeac2cae0f2be14/) — published file identity.
- [VirusTotal file report](https://www.virustotal.com/gui/file/628b3b20833e443ca41ba96ed7d9dcb81fb9b1c57a2bee41caeac2cae0f2be14) — existing reputation and shortcut metadata.

### Static analysis resources

- [Microsoft Shell Link format](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/) — Windows shortcut file structure.
- [LNKInfo documentation](https://github.com/libyal/liblnk/blob/main/manuals/lnkinfo.1) — structured shortcut analysis.
- [ExifTool LNK tags](https://exiftool.org/TagNames.pdf#page=805) — independent metadata fields.

### MITRE ATT&CK and incident response

- [MITRE ATT&CK framework](https://attack.mitre.org/) — attacker behavior classification.
- [DeskRAT technique mapping](../../malware/deskrat/mitre-attack/README.md) — static evidence and execution-related limitations.
- [CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/publications/Cybersecurity_Incident_Vulnerability_Response_Playbooks_508C.pdf) — recommended response procedures.
- [Joint Chiefs of Staff incident categories (CAT 0: Training and Exercises)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) — training classification reference.
