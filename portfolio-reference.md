[Back to concise portfolio](README.md)

# Cybersecurity Portfolio | Threat Hunting, DFIR & Malware Analysis

**James Banday** · Proactive Threat Hunting, Digital Forensics & Incident Response, Malware Analysis, Reverse Engineering and Detection Engineering

A collection of practical, step-by-step cybersecurity investigations using authorized lab environments and published threat research. Each guide explains what the analyst did, what the evidence showed, and what remains unconfirmed.

## Latest investigations

| Investigation | What was accomplished |
|---|---|
| [HTB SOC337 – Lazarus phishing investigation](incident-response/soc337-lazarus-phishing/incident-report.md) | 100% simulator success (score 25); correlated email, browser, Windows and Sysmon records; verified archive hashes and five extracted files; confirmed email deletion and endpoint containment. |
| [Defender XDR suspicious endpoint activity](incident-response/defender-suspicious-endpoint-activity/incident-report.md) | Documented two high-severity alerts, verified case closure status, recorded evidence limitations and reported VM decommissioning. |
| [Defender XDR endpoint lab alert triage](incident-response/defender-lab-alert-triage/incident-report.md) | Reviewed 40 alerts and 69/69 prevented file evidence records; verified separate endpoint isolation and documented pending closure checks. |
| [Cross-APT Threat Hunt Correlation](threat-hunt/proactive-threat-hunt-correlation/README.md) | MITRE ATT&CK Navigator comparison of four named actor/cluster hunts and ten proactive threat cases, 31 mapped techniques, scored JSON layers and 20 evidence screenshots. |
| [Patchwork / QuasarRAT](threat-hunt/patchwork/README.md) | Ghidra, Sysmon, Noriben, YARA and eight Defender KQL searches. Verified the completed recovery scan; cloud hunt inconclusive. [Incident report](incident-response/patchwork/incident-report.md) · 48 evidence figures. |
| [WannaCry ransomware](malware/wannacry/README.md) | Malware analysis, YARA, SPL, Autopsy and The Sleuth Kit. Verified 16 evidence files and recovered four training files; no successful ransomware execution confirmed. [Incident report](incident-response/wannacry/incident-report.md) · 56 figures. |
| [BLINDINGCAN published-research analysis](malware/blindingcan/README.md) | Built a harmless research analyzer using Visual Studio Enterprise and reverse-engineered five functions with IDA Pro. [Research report](incident-response/blindingcan/incident-report.md) · 19 figures. |
| [DeskRAT](static-analysis/deskrat/README.md) | Examined a suspicious Windows shortcut using hashes, LNKInfo and ExifTool, without executing it. [Incident report](incident-response/deskrat/incident-report.md) · 18 figures. |
| [Storm-3429 / Ivanti ITSM](threat-hunt/storm-3429/README.md) | Reviewed 26 published IP indicators and 17,023 Microsoft Graph records; no exact matches. Missing sign-in IP data limited the assessment. [Incident report](incident-response/storm-3429/incident-report.md) · 35 figures. |
| [O-UNC-103 / ARTEX](threat-hunt/o-unc-103/README.md) | Investigated cloud identity activity using Microsoft Entra ID, Defender and Sentinel. No unauthorized access confirmed in the reviewed records. [Incident report](incident-response/o-unc-103/incident-report.md). |

## Explore by investigation discipline

| Section | What you'll learn |
|---|---|
| [Proactive Threat Hunting](threat-hunt/README.md) | Search security records for suspicious activity before an alert is raised. |
| [Malware Analysis](malware/README.md) | Examine suspicious software to understand the available evidence. |
| [Static Analysis](static-analysis/README.md) | Identify file formats, fingerprints and readable text without running the file. |
| [Reverse Engineering](reverse-engineering/README.md) | Examine compiled instructions with Ghidra or IDA Pro to understand program structure. |
| [Dynamic Analysis](dynamic-analysis/README.md) | Review recorded process, file and security activity, including harmless monitoring exercises. |
| [Detection Engineering](detection-engineering/README.md) | Build and validate defensive YARA rules, SPL searches and KQL queries. |
| [Digital Forensics](digital-forensics/README.md) | Preserve, examine, recover and verify digital evidence. |
| [Troubleshooting](troubleshooting/README.md) | Find common errors, causes and fixes across all practice investigations. |
| [Incident Response](incident-response/README.md) | Document findings, determine scope, coordinate response and validate recovery. |

## Start here

Choose a guide that matches the skills you want to practice.

| Objective | Recommended guide | What you need |
|---|---|---|
| Investigate an alert without a lab | [Synthetic SOC walkthrough](threat-hunt/soc-escalation/README.md) | Sample evidence and a written handoff; Python optional. |
| Compare threat groups and campaign techniques | [ATT&CK Navigator correlation](threat-hunt/proactive-threat-hunt-correlation/README.md) | MITRE ATT&CK Navigator and the supplied JSON layers. |
| Learn detection engineering basics | [Beginner command cheat sheet](detection-engineering/detection-engineering-cheat-sheet/README.md) | Public research tools, ATT&CK Navigator and an authorized Windows practice VM. |
| Learn Splunk searches | [Beginner SPL walkthrough](threat-hunt/APT29/beginner-spl-walkthrough.md) | Splunk and built-in practice data. |
| Investigate recorded network traffic | [ClearFake ClickFix](threat-hunt/clearfake-amatera/README.md) | A Linux lab, saved packet capture, Zeek and Wireshark. |
| Examine suspicious files safely | [Static analysis guides](static-analysis/README.md) | Start with documented findings; no malware execution required. |
| Recover and verify a file | [Linux cron forensic lab](digital-forensics/linux-dfir-cron/README.md) | Kali Linux and The Sleuth Kit; synthetic evidence is provided. |

## Additional investigations

- [APT29 / Midnight Blizzard](threat-hunt/APT29/README.md) · [HashWhisker](threat-hunt/hashwhisker/README.md) · [RandApp / DotNetAgent](threat-hunt/randapp/README.md)
- [njRAT](threat-hunt/njrat/README.md) · [RKPRootkit](malware/rkprootkit/README.md) ([forensics](digital-forensics/rkprootkit/README.md) · [hunt](threat-hunt/rkprootkit/README.md))
- [ClearFake / ACR-Amatera](threat-hunt/clearfake-amatera/README.md) · [MacFinger / DownTheDRAIN](threat-hunt/macfinger-down-the-drain/README.md) · [Defender email investigation](threat-hunt/defender-email-awareness/README.md)
- [Linux forensics cheat sheet](digital-forensics/linux-forensics-cheat-sheet/README.md) · [Windows disk and memory forensics](digital-forensics/windows-dfir/README.md)

## How to use this portfolio

1. Select an investigation or discipline.
2. Follow the walkthrough and read the short explanations of the tools and commands.
3. Compare the results with the numbered screenshots.
4. Review the incident report, findings and limitations.

Case overviews link directly to the detailed guides, detection rules, queries and shared evidence. Use only authorized data. A zero-match result does not prove that a system is safe when logging coverage is missing. No malware executables or private raw logs are included.

## Reference

[APT29 query desk](detection-engineering/APT29/queries/README.md) · [Splunk setup](threat-hunt/APT29/setup-guide.md) · [Troubleshooting](troubleshooting/threat-hunt/APT29/troubleshooting-runbook.md) · [Briefing and runbook](threat-hunt/APT29/deliverables/README.md) · [Incident report template](templates/incident-report.md)

**Author:** [James Banday](https://github.com/jbanday808)