# Static malware analysis

[Back to walkthrough](../../malware/wannacry/README.md) · [Reverse engineering](../../reverse-engineering/wannacry/README.md)

**Objective:** Verify the suspicious file and collect readable evidence without launching it. Use authorized, already-preserved evidence in a dedicated isolated VM; use a harmless Windows PE for practice if an approved sample is not available. Do not download or execute the ransomware to reproduce this guide.

**What is static malware analysis?** Static malware analysis is the examination of a suspicious file without opening it as a running program. For example, an analyst can check its file type, readable text and digital fingerprint to identify potential signs of malware. This helps the analyst investigate the file without executing it.

## Step 2 – Prepare the lab

**Why it matters:** An isolated laboratory limits the risk of malware reaching other computers. A clean snapshot provides a known starting point.

1. Prepare Kali and tools before introducing evidence. Use a clean snapshot and disconnect the virtual network adapter, shared folders, clipboard, drag-and-drop and USB passthrough. Verify both hypervisor and guest settings. Do not reconnect an environment containing live malware.
2. Check the network and tools:

~~~bash
ip -br addr
~~~
**Purpose:** Lists interface state. The active external adapter must be disconnected; loopback is local only.

~~~bash
ip route
~~~
**Purpose:** Checks for active external routes. A route marked linkdown means the recorded network link was down when checked, but does not establish that every connection or shared channel was disabled.

**Finding:** Kali displayed a linkdown route. The network and sharing settings still required independent verification.

![Figure 01: Kali network route check showed linkdown; private addresses removed.](../../malware/wannacry/screenshots/01_lab_preparation.png)

*Figure 01: Kali network route check showed linkdown; private addresses removed.*

~~~bash
command -v ghidra 7z file strings sha256sum
~~~
**Purpose:** Checks the installed tools.

~~~bash
mkdir -p ~/Malware-Analysis/WannaCry/{original,evidence,ghidra-project,screenshots,reports}
~~~
**Purpose:** Separates source archive, working evidence, program analysis, figures and reports.

~~~bash
cd ~/Malware-Analysis/WannaCry
~~~
**Purpose:** Opens the case directory.

![Figure 02: Five case folders organized for evidence and analysis.](../../malware/wannacry/screenshots/02_investigation_folders.png)

*Figure 02: Five case folders organized for evidence and analysis.*

**Finding:** Five case folders were prepared.

**Why it matters:** Keeping source evidence separate from working files and reports prevents accidental changes.

## Step 3 – Identify and verify the file

### 1. Review existing sample information

**What are MalwareBazaar and VirusTotal?** MalwareBazaar is a database of known malware-related file information, and VirusTotal shows results from different security products. For example, an analyst can compare a suspicious file's digital fingerprint with an existing report to see whether security tools previously flagged it. Neither service proves that a file ran on a computer.

| Field | Value |
|---|---|
| Family label in captured metadata | WannaCry |
| First seen | 2026-12-25 05:15:17 UTC |
| Uncompressed member size | 75,776 bytes |
| SHA-256 | 6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53 |
| Local analysis label | sghvvx2mz.exe |
| Actual format | PE32+ Windows DLL, x86-64, six sections |

**Finding:** MalwareBazaar displayed 15 vendor detections; VirusTotal displayed 41/64 detections.

**Why it matters:** Multiple detections support further investigation, but do not show that the file ran. The services use different sources and captured times, so their numbers should not be combined.

![Figure 03: Captured MalwareBazaar metadata: WannaCry label, 75,776-byte file and 15 vendor detections.](../../malware/wannacry/screenshots/03_sample_metadata.png)

*Figure 03: Captured MalwareBazaar metadata: WannaCry label, 75,776-byte file and 15 vendor detections.*

![Figure 04: Existing VirusTotal report: 41/64 detections and x86-64 DLL metadata.](../../malware/wannacry/screenshots/04_virustotal_hash_verification.png)

*Figure 04: Existing VirusTotal report: 41/64 detections and x86-64 DLL metadata.*

The published filename and local analysis label are not proof of original attacker naming. Use the exact hash, not a filename, to identify the file. On a separate clean device, consult existing reputation reports by hash; never upload or download executable payloads for this walkthrough.

### 2. Check the archive and SHA-256

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) is a method for creating a digital fingerprint of a file, displayed as 64 hexadecimal characters. For example, an analyst can compare the fingerprint before and after examining a file to check whether its contents changed. Matching fingerprints provide strong evidence that the files contain the same data.

The original ZIP was preserved under original/WannaCry_sample.zip; the archive contained one 75,776-byte member. The local file was verified against the published member hash. The example below assumes the authorized archive and static working copy are already present.

~~~bash
7z l original/WannaCry_sample.zip
~~~
**Purpose:** Lists archive members without executing them.

![Figure 05: Archive listing identified one 75,776-byte member.](../../malware/wannacry/screenshots/05_wannacry_archive_contents.png)

*Figure 05: Archive listing identified one 75,776-byte member.*

~~~bash
ls -lh original/
~~~
**Purpose:** Confirms the preserved archive exists.

![Figure 06: The original archive was moved into the case's original folder.](../../malware/wannacry/screenshots/06_wannacry_archive_preservation.png)

*Figure 06: The original archive was moved into the case's original folder.*

~~~bash
set -o pipefail
~~~
**Purpose:** Reports failures in a command pipeline.

~~~bash
7z x -so original/WannaCry_sample.zip | sha256sum
~~~
**Purpose:** Reads the archived member to calculate its fingerprint without launching or saving a new executable.

![Figure 07: Archived member SHA-256 matched the published sample hash.](../../malware/wannacry/screenshots/07_wannacry_sha256_verification.png)

*Figure 07: Archived member SHA-256 matched the published sample hash.*

~~~bash
7z x -so original/WannaCry_sample.zip | file -
~~~
**Purpose:** Independently identifies the actual format.

**Finding:** The SHA-256 matched the published hash, and the file was identified as a 64-bit Windows DLL (PE32+), containing six sections.

**What is PE?** A Portable Executable (PE) is a standard file format Windows uses to organize program instructions and information. For example, an EXE application, a DLL supporting file and many Windows drivers use the PE format. PE32+ identifies the 64-bit version of this format. Renaming a file does not change its actual format.

**Why it matters:** A filename alone can be misleading. The format and hash provide stronger evidence of file identity.

![Figure 08: File identified a PE32+ x86-64 Windows DLL with six sections.](../../malware/wannacry/screenshots/08_wannacry_file_identification.png)

*Figure 08: File identified a PE32+ x86-64 Windows DLL with six sections.*

### 3. Examine readable strings

**What are strings?** Strings are readable pieces of text stored inside a file. For example, an analyst may find a filename, website address or message inside a suspicious file. ASCII and Unicode are two ways computers store text; examining both helps uncover potential indicators.

~~~bash
7z x -so original/WannaCry_sample.zip | strings -a -n 6 > evidence/ascii_strings.txt
~~~
**Purpose:** Extracts readable ASCII text (six characters or longer).

~~~bash
7z x -so original/WannaCry_sample.zip | strings -a -el -n 6 > evidence/unicode_strings.txt
~~~
**Purpose:** Extracts readable UTF-16LE text.

~~~bash
wc -l evidence/ascii_strings.txt evidence/unicode_strings.txt
~~~
**Purpose:** Counts lines, not unique indicators.

![Figure 09: 190 ASCII and 51 Unicode lines extracted, 241 total.](../../malware/wannacry/screenshots/09_wannacry_strings_extraction.png)

*Figure 09: 190 ASCII and 51 Unicode lines extracted, 241 total.*

~~~bash
grep -Ein 'ransom|decrypt|bitcoin|\.wncry|\.wnry' evidence/ascii_strings.txt evidence/unicode_strings.txt
~~~
**Purpose:** Checks selected ransomware-related text. No results do not establish benignness.

**Finding:** 190 ASCII and 51 Unicode lines were extracted, for **241 total lines**. The five selected ransomware-related search terms returned no matches.

**Why it matters:** Strings help identify possible indicators. A missing keyword does not mean a file is safe because text may be stored in other forms or may not be present.

![Figure 10: The selected ransomware-related keyword search returned no matches.](../../malware/wannacry/screenshots/10_wannacry_strings_indicators.png)

*Figure 10: The selected ransomware-related keyword search returned no matches.*

### 4. Verify the existing analysis copy

~~~bash
chmod 400 evidence/sghvvx2mz.exe
~~~
**Purpose:** Makes the already-present working file read-only and non-executable under Kali's file permissions. Extension and permissions are not a substitute for isolation.

~~~bash
sha256sum evidence/sghvvx2mz.exe
~~~
**Purpose:** Checks file identity independently.

**Finding:** The read-only copy matched the archive member and published SHA-256. An attempted overwrite was denied.

**Why it matters:** Read-only permissions protect the working evidence against accidental changes. If the fingerprint changes, stop and investigate; do not alter the original or run the DLL.

![Figure 11: Verified the analysis copy's SHA-256; later corrected the permissions target.](../../malware/wannacry/screenshots/11_ghidra_analysis_verification.png)

*Figure 11: Verified the analysis copy's SHA-256; later corrected the permissions target.*

![Figure 12: Repeated SHA-256 verification after preserving the working copy.](../../malware/wannacry/screenshots/12_read_only_evidence_protection.png)

*Figure 12: Repeated SHA-256 verification after preserving the working copy.*

### 5. Preserve the static evidence

~~~bash
sha256sum original/WannaCry_sample.zip evidence/sghvvx2mz.exe evidence/ascii_strings.txt evidence/unicode_strings.txt > evidence/analysis.sha256
~~~
**Purpose:** Records four fingerprints.

~~~bash
sha256sum -c evidence/analysis.sha256
~~~
**Purpose:** Compare the four original files with their recorded fingerprints. The manifest applies to the original static evidence, not the later training disk image.

**Finding:** All four files returned OK.

**Why it matters:** Matching fingerprints provide strong evidence that the preserved files have not changed.

## Summary of Findings

| Check | Verified result |
|---|---|
| File identity | SHA-256 matched; 75,776-byte 64-bit DLL |
| Reputation | VirusTotal 41/64; MalwareBazaar 15 detections |
| Readable text | 241 extracted string lines |
| Selected keyword search | No matches |
| Static evidence integrity | 4 of 4 files verified |

**Conclusion:** The file's fingerprint, format and reputation support the WannaCry association. Static analysis alone does not establish malware execution or compromise.

[Proceed to reverse engineering](../../reverse-engineering/wannacry/README.md)
