# Static malware analysis: QuasarRAT
[Back to walkthrough](../../threat-hunt/patchwork/README.md)

**Objective:** Identify the file and establish its digital fingerprint without running the file.

**What is static malware analysis?** Examining a suspicious file without opening it as a program. For example, an analyst can read its filename, file type and text to identify possible warning signs.

## Step 1 – Understand the threat

Review the public reference and existing reputation records. The selected sample's reputation was **45/68** in VirusTotal. Family labels and sandbox detections support investigation, but do not prove threat-actor attribution or behavior on this VM.
![Figure 01: VirusTotal file identity and reputation: 45 of 68 engines flagged the sample.](../../threat-hunt/patchwork/screenshots/01_quasarrat_virustotal_file_reputation.png)

*Figure 01: VirusTotal file identity and reputation: 45 of 68 engines flagged the sample.*

![Figure 02: VirusTotal family label: Quasar/Qasar; vendor classification, not attribution.](../../threat-hunt/patchwork/screenshots/02_virustotal_malware_family_detection.png)

*Figure 02: VirusTotal family label: Quasar/Qasar; vendor classification, not attribution.*

![Figure 03: Crowdsourced Sigma and IDS results; third-party observations only.](../../threat-hunt/patchwork/screenshots/03_virustotal_sigma_detections.png)

*Figure 03: Crowdsourced Sigma and IDS results; third-party observations only.*

![Figure 04: Three high and three low IDS matches shown by VirusTotal.](../../threat-hunt/patchwork/screenshots/04_virustotal_ids_detections.png)

*Figure 04: Three high and three low IDS matches shown by VirusTotal.*

## Step 2 – Prepare the lab

Use an authorized offline analysis VM with networking, clipboard and shared folders disconnected. Do not download additional samples or connect the analysis VM to the internet.

~~~bash
ip -br addr
~~~
**Purpose:** Check network interface status; eth0 was down.

~~~bash
ip route
~~~
**Purpose:** Check for IPv4 routes; no routes were returned.

![Figure 05: Kali external interface down and no IPv4 default route.](../../threat-hunt/patchwork/screenshots/05_kali_network_isolation_verified.png)

*Figure 05: Kali external interface down and no IPv4 default route.*

~~~bash
mkdir -p ~/Malware-Analysis/Patchwork-QuasarRAT/{original,evidence,ghidra-project,rules,reports,screenshots}
~~~
**Purpose:** Organize evidence, analysis files and reports.

~~~bash
cd ~/Malware-Analysis/Patchwork-QuasarRAT
~~~
**Purpose:** Move to the case directory.

Use the already-preserved archive, `original/QuasarRAT_sample.zip`. Its SHA-256 was `f07aaa07cfb695a3fbdd5ab300a4bda9f601a42278f150158699068300d2714c`.
~~~bash
sha256sum original/QuasarRAT_sample.zip
~~~
**Purpose:** Record the archive fingerprint.

~~~bash
7z l original/QuasarRAT_sample.zip
~~~
**Purpose:** List archive contents without running the file.

![Figure 06: Archive member listing: one 3,279,200-byte Windows file.](../../threat-hunt/patchwork/screenshots/06_quasarrat_archive_preservation.png)

*Figure 06: Archive member listing: one 3,279,200-byte Windows file.*


## Step 3 – Identify and verify the file

**What is SHA-256?** SHA-256 creates a 64-character digital fingerprint for a file. For example, two copies with identical fingerprints can be checked to see whether their contents match. A matching hash alone does not show what a program does.

~~~bash
7z x -so original/QuasarRAT_sample.zip | sha256sum
~~~
**Purpose:** Read the archived member's bytes into the hash tool, without executing it.

**Verified hash:** `b6d48c125cbc7e307594d69991faeb8b8be83bf3c1ad47fe882fa6a55bee2850`

![Figure 07: Archived member SHA-256 matches the published sample.](../../threat-hunt/patchwork/screenshots/07_quasarrat_sha256_verification.png)

*Figure 07: Archived member SHA-256 matches the published sample.*

**What is a Portable Executable (PE)?** A Windows file format containing instructions or supporting information for an application. For example, Windows uses PE files for programs and DLLs. The file header helps identify a program even if its filename is misleading.
~~~bash
7z x -so original/QuasarRAT_sample.zip | file -
~~~
**Purpose:** Identify the file format.

![Figure 08: File identifies 32-bit Windows GUI PE; six sections.](../../threat-hunt/patchwork/screenshots/08_quasarrat_file_identification.png)

*Figure 08: File identifies 32-bit Windows GUI PE; six sections.*

**What are strings?** Readable text inside a file, such as filenames or messages. For example, an installer name may help identify an artifact, without proving actual activity.
~~~bash
7z x -so original/QuasarRAT_sample.zip | strings -a -n 6 > evidence/ascii_strings.txt
~~~
**Purpose:** Save readable single-byte text.

~~~bash
7z x -so original/QuasarRAT_sample.zip | strings -a -el -n 6 > evidence/unicode_strings.txt
~~~
**Purpose:** Save readable UTF-16 little-endian text.

~~~bash
wc -l evidence/ascii_strings.txt evidence/unicode_strings.txt
~~~
**Purpose:** Count extracted lines, not unique strings.

![Figure 09: Extracted 5,957 ASCII and 21 Unicode string lines.](../../threat-hunt/patchwork/screenshots/09_quasarrat_static_string_extraction.png)

*Figure 09: Extracted 5,957 ASCII and 21 Unicode string lines.*

~~~bash
grep -Ein 'quasar|bravebrowser|svchost|powershell|Zone.Identifier|PSScriptPolicyTest' evidence/ascii_strings.txt evidence/unicode_strings.txt | tee evidence/indicator_strings.txt
~~~
**Purpose:** Search selected indicator words and save the results.

![Figure 10: Two selected installer-name string references.](../../threat-hunt/patchwork/screenshots/10_quasarrat_static_indicator_review.png)

*Figure 10: Two selected installer-name string references.*

Two matching lines were observed: `BraveBrowserSetup` and `BraveBrowserSetup-BRV010.exe`. Other selected words did not match, which is not proof that corresponding capabilities are absent.

The working copy was already saved as `evidence/sample.bin` in the offline VM. Preserve it read-only; do not rename to an executable or launch it.
~~~bash
chmod 400 evidence/sample.bin
~~~
**Purpose:** Protect the existing working copy from ordinary modification.

~~~bash
sha256sum evidence/sample.bin
~~~
**Purpose:** Confirm the working copy matches the archive member.

![Figure 11: Read-only working evidence and matching SHA-256.](../../threat-hunt/patchwork/screenshots/11_quasarrat_read_only_evidence.png)

*Figure 11: Read-only working evidence and matching SHA-256.*

~~~bash
sha256sum original/QuasarRAT_sample.zip evidence/sample.bin evidence/*_strings.txt > evidence/analysis.sha256
~~~
**Purpose:** Create the evidence fingerprint manifest.

~~~bash
sha256sum -c evidence/analysis.sha256
~~~
**Purpose:** Verify all five evidence files.

![Figure 12: All five static evidence files passed verification.](../../threat-hunt/patchwork/screenshots/12_static_evidence_integrity.png)

*Figure 12: All five static evidence files passed verification.*

**Finding:** 32-bit Windows PE, six sections; 5,978 extracted lines and two selected text references. All five preserved files passed verification.

[Next: Reverse engineering](../../reverse-engineering/patchwork/README.md)
