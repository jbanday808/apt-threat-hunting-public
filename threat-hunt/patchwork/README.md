# Patchwork APT | QuasarRAT Proactive Threat Hunt & Malware Analysis

**Author:** James Banday  
**Date:** December 26, 2026 (HST)  
**Case ID:** INC2026-1226-PATCHWORK  
**Outcome:** **CAT 2 – User Level Intrusion (simulated training label); cloud hunt INCONCLUSIVE**

An authorized isolated laboratory investigation of a QuasarRAT-associated sample, covering threat intelligence, static analysis, Ghidra reverse engineering, Windows forensic monitoring, detection engineering and incident response. The sample was launched in the lab despite an initialization error; security software reported backdoor-related artifacts. No production compromise, unauthorized user-level access, external command-and-control communication or attribution to Patchwork was confirmed. The historical CAT 2 designation is a simulated scenario label only; the authorized exercise remains CAT 0 in actual reporting context.

## Overview

### What is Patchwork?

Patchwork is a cyber-espionage group known for targeting organizations to collect information. For example, a targeted email may entice a recipient to open a suspicious file. Published reporting has historically associated Patchwork with QuasarRAT, but this does not establish the actor behind the particular sample.

### What is QuasarRAT?

QuasarRAT is a remote administration tool that can be abused as a remote-access Trojan (RAT). For example, an unauthorized operator could use a RAT to control a computer remotely. The analyzed file is associated with QuasarRAT by public reputation, not a verified link to a Patchwork intrusion.

![Diagram 01: Observed defensive investigation and security response](diagrams/patchwork-observed-flow.svg)

**Diagram 01:** Local evidence shows a process launch, suspicious file activity, Defender-reported persistence artifacts and removal. External control and task execution remain unverified. The earlier quarantine preceded the captured launch.

### Analysis objective

Verify the file, identify suspicious indicators without running it during static review, investigate existing Windows monitoring evidence, validate defensive detections and search authorized Microsoft Defender telemetry.

## Tools and software used

| Tool | Purpose |
|---|---|
| VMware, Kali Linux and Windows 11 | Isolated environments for evidence examination and monitoring. |
| MalwareBazaar and VirusTotal | Compare public file fingerprints, names and reported security detections. |
| 7-Zip, File, Strings, SHA-256 | Inspect archived material, identify format, read text and verify integrity. |
| Ghidra 12.2 | Examine program structure, strings and functions without execution. |
| Sysmon64 | Review recorded Windows process and endpoint activity. |
| Noriben 2.0.4 and Process Monitor | Capture and summarize Windows system events. |
| Microsoft Defender Antivirus | Review recorded local detections, quarantine and removal. |
| Microsoft Defender XDR and KQL | Hunt historical endpoint records for specific indicators. |
| Microsoft Sentinel Intel explorer | Prepare structured threat intelligence indicators for analysis. |
| YARA | Detect the exact verified sample without running it. |
| MITRE ATT&CK | Describe observed or reported behavior, not automatically establish attribution. |

## How to read the investigation

Each section explains **what the tool does**, **what was found**, and **why it matters**. An empty result may mean details were never recorded, and a suspicious filename alone does not prove compromise.

## Step-by-step investigation

Follow the linked sections in order. Screenshots are sanitized and placed beside the relevant steps. Use already-preserved evidence or harmless training files. Do not reproduce the live malware launch.

### Step 1 – Understand the threat
Review historical Patchwork reporting and define a scoped hypothesis: whether existing evidence supports the presence or activity of this exact QuasarRAT-associated sample.
[Threat intelligence and reputation (Figures 01–04)](../../static-analysis/patchwork/README.md#step-1--understand-the-threat)

### Step 2 – Prepare the laboratory
Disconnect networking and shared channels, preserve the archive and organize evidence.
[Lab preparation (Figures 05–06)](../../static-analysis/patchwork/README.md#step-2--prepare-the-lab)

### Step 3 – Verify and examine the file
The archived member matched SHA-256, was **3,279,200 bytes** and identified as a 32-bit Windows PE with six sections. Extracted **5,978 string lines**.
![Figure 08: File identifies 32-bit Windows GUI PE; six sections.](screenshots/08_quasarrat_file_identification.png)

*Figure 08: File identifies 32-bit Windows GUI PE; six sections.*

[Static analysis (Figures 07–12)](../../static-analysis/patchwork/README.md#step-3--identify-and-verify-the-file)

### Step 4 – Import into Ghidra
Confirm the file identity, format and import limitations.
[Import (Figures 13–14)](../../reverse-engineering/patchwork/README.md#step-4--import-and-analyze)

### Step 5 – Reverse engineering
Ghidra showed **83 defined strings**, two filtered installer-name references, and six function entries. Metadata names BraveBrowserSetup and FiveM External were inconsistent; the inconsistency is a clue, not an attribution.
![Figure 17: 83 defined strings, filtered to two installer references.](screenshots/17_ghidra_defined_strings.png)

*Figure 17: 83 defined strings, filtered to two installer references.*

[Static review (Figures 15–19)](../../reverse-engineering/patchwork/README.md#step-5--examine-static-evidence)

### Step 6 – Validate YARA
One combined rule matched both known strings and the exact sample hash. A Linux ELF control did not match; a Windows negative-control file was unavailable.
[Rule and testing (Figures 20–22)](../../detection-engineering/patchwork/README.md)

### Step 7 – Review Windows monitoring evidence
Sysmon was running and Defender protection was enabled. Noriben recorded the sample process launch and a related file-access/create event; an initialization error did not prove execution was prevented.
![Figure 27: Noriben recorded initial process creation and a related CreateFile event.](screenshots/27_noriben_quasarrat_execution_timeline.png)

*Figure 27: Noriben recorded initial process creation and a related CreateFile event.*

[Windows monitoring (Figures 23–27)](../../dynamic-analysis/patchwork/README.md#step-7--review-windows-monitoring)

### Step 8 – Triage and preserve evidence
Defender reported severe backdoor quarantine and removal of associated files and task artifacts. All **13 Windows evidence files** passed SHA-256 verification prior to restoration.
![Figure 31: Defender displayed Threat removed for the second detection.](screenshots/31_defender_backdoor_persistence_removed.png)

*Figure 31: Defender displayed Threat removed for the second detection.*

[Defender response and evidence (Figures 28–34, 46–48)](../../dynamic-analysis/patchwork/README.md#step-8--preserve-and-review-the-evidence)

### Step 9 – Prepare threat intelligence
Configure the exact SHA-256 in Intel explorer, distinct from endpoint blocking. The form passed conflict validation; the final saved-object state was not captured.
[IOC setup (Figures 35–37)](../../detection-engineering/patchwork/kql/README.md#intel-explorer-indicator)

### Step 10 – Conduct proactive hunting
Run the eight documented KQL searches, including coverage and seven indicator checks. The VM's historical coverage totaled **25,841 events**; latest records predated the lab. All seven targeted searches returned zero matches.
![Figure 38: Seven-day VM cloud coverage: five log types, 25,841 records, latest December 25.](screenshots/38_defender_telemetry_coverage.png)

*Figure 38: Seven-day VM cloud coverage: five log types, 25,841 records, latest December 25.*

[Proactive threat hunt walkthrough](threat-hunt/README.md) · [Fine-tuned KQL queries (Figures 38–45)](../../detection-engineering/patchwork/kql/README.md)

### Step 11 – MITRE ATT&CK and response
Map the observed lab launch and Defender-reported task artifacts separately from historical campaign behavior. Do not assume successful persistence or outside access.
[ATT&CK mapping](mitre-attack/README.md) · [Seven-step response guide](../../incident-response/patchwork/incident-response.md)

### Step 12 – Final incident report
Document the observed local events, incomplete cloud coverage, containment measures and recovery limitations.
[TheHive-style incident report](../../incident-response/patchwork/incident-report.md)

## Summary of Findings

| Investigation area | Verified result |
|---|---|
| File identity | SHA-256 matched; 3,279,200 B; VirusTotal 45/68 |
| Static analysis | 5,957 ASCII + 21 Unicode lines; two selected text matches |
| Reverse engineering | 83 defined strings; six functions; six PE sections |
| Local monitoring | Process launch observed; related file activity; Defender-reported task artifact |
| Detection engineering | One exact-sample YARA match; Linux control no match |
| Evidence integrity | Five Kali files, one rule checksum and 13 Windows files passed checks |
| Defender XDR | Eight searches; 25,841 historical VM records, seven targeted zero-match results |
| Recovery | Known suspicious paths and task absent in scoped checks; full scan completed, 1,596,106 files scanned, zero threats found; new baseline snapshot saved |

**Why it matters:** Local evidence and cloud telemetry answer different questions. Missing cloud records cannot disprove observed local activity.

## Supporting material

- [Diagrams and workflow](diagrams/README.md)
- [Screenshot index](screenshots/README.md): 48 sanitized figures.
- [Troubleshooting, errors and fixes](../../troubleshooting/threat-hunt/patchwork/README.md)
- [Digital forensics and evidence limitations](../../digital-forensics/patchwork/README.md)
- [Proactive threat hunt](threat-hunt/README.md)
- [YARA and KQL](../../detection-engineering/patchwork/README.md)

**Evidence note:** No malware sample, raw private logs or quarantine contents are included. IDA Pro, Splunk SPL and disk-image forensic acquisition were not completed in this case; do not claim results from those tools.

## References

- [MITRE Patchwork G0040](https://attack.mitre.org/groups/G0040/) · [QuasarRAT S0262](https://attack.mitre.org/software/S0262/)
- [Volexity historical Patchwork research](https://www.volexity.com/blog/2018/06/07/patchwork-apt-group-targets-us-think-tanks/)
- [Group-IB Patchwork research](https://www.group-ib.com/blog/patchwork-exposed/) (separate reporting; exact sample attribution unverified)
- [Public sample metadata](https://bazaar.abuse.ch/sample/b6d48c125cbc7e307594d69991faeb8b8be83bf3c1ad47fe882fa6a55bee2850/) · [VirusTotal report](https://www.virustotal.com/gui/file/b6d48c125cbc7e307594d69991faeb8b8be83bf3c1ad47fe882fa6a55bee2850)
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Noriben](https://github.com/Rurik/Noriben)
- [Defender Advanced Hunting schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables) · [Intel explorer](https://learn.microsoft.com/en-us/defender-xdr/threat-intelligence-explorer)
- [Historical DoD category reference](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51)

[Threat hunt index](../README.md) · [Malware analysis index](../../malware/README.md) · [QuasarRAT malware guide](../../malware/quasarrat/README.md)
