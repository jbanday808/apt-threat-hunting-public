# Cybersecurity Portfolio | Threat Hunting, DFIR & Malware Analysis

Practical cybersecurity investigations, detection validation and evidence-based reporting using authorized labs and public research.

## Latest investigations

| Case | Key finding |
|---|---|
| [SOC220 – Big Head ransomware investigation](incident-response/soc220-big-head-ransomware/incident-report.md) | HTB SOC Range; Critical True Positive; 86% simulator success, score 30; targeted Startup remediation verified, full scan pending. |
| [SOC343 – WinRAR zero-day investigation](incident-response/soc343-winrar-zero-day/incident-report.md) | HTB SOC Range; Critical True Positive; 100% simulator success, score 40; endpoint contained and targeted eradication verified. |
| [SOC337 – Lazarus phishing investigation](incident-response/soc337-lazarus-phishing/incident-report.md) | HTB SOC Range; True Positive, 100% simulator success, malicious archive verified; email deleted and endpoint contained. |
| [Case 5 – Suspicious Activity](incident-response/defender-suspicious-endpoint-activity/incident-report.md) | Two High alerts resolved; Benign Positive – Security Testing. |
| [Case 4 – Attack Disruption](incident-response/defender-attack-disruption/incident-report.md) | Confirmed automatic isolation; two resolved High alerts; classification Not Set. |
| [Case 3 – Multiple Threat Families](incident-response/defender-lab-alert-triage/incident-report.md) | 40 alerts, 69 prevented evidence entries, one verified quarantine. |
| [Case 2 – WannaCry](incident-response/wannacry/incident-report.md) | One resolved Medium alert; no successful execution confirmed; four evidence entries still Active. |
| [Introduction to Detection Engineering](detection-engineering/detection-engineering-cheat-sheet/README.md) | 29/29 HTB Academy sections completed; defensive study reference and alert tuning. |
| [WinDbg](dynamic-analysis/windbg/README.md) | Dynamic analysis professional development in progress. |

## Explore by investigation discipline

| Section | Purpose |
|---|---|
| [Detection Engineering](detection-engineering/README.md) | Develop and validate detections. |
| [Digital Forensics](digital-forensics/README.md) | Preserve, examine and verify evidence. |
| [Dynamic Analysis](dynamic-analysis/README.md) | Review recorded software activity. |
| [Incident Response](incident-response/README.md) | Scope, respond, validate and document. |
| [Malware Analysis](malware/README.md) | Assess suspicious software safely. |
| [Reverse Engineering](reverse-engineering/README.md) | Examine program structure. |
| [Static Analysis](static-analysis/README.md) | Inspect files without execution. |
| [Templates](templates/README.md) | Reusable report and handoff format. |
| [Threat Hunt](threat-hunt/README.md) | Search approved security records for threats. |
| [Troubleshooting](troubleshooting/README.md) | Document errors, fixes and verification. |

## Start here

- [Detection Engineering Cheat Sheet](detection-engineering/detection-engineering-cheat-sheet/README.md) · [SPL query catalog](detection-engineering/spl-query-catalog.md)
- [MITRE ATT&CK correlation](threat-hunt/proactive-threat-hunt-correlation/README.md) · [Synthetic SOC walkthrough](threat-hunt/soc-escalation/README.md)
- [Linux forensic lab](digital-forensics/linux-dfir-cron/README.md) · [Incident report template](templates/incident-report.md)

## Additional investigations

[Complete project index and detailed references](portfolio-reference.md#additional-investigations)

## How to use this portfolio

Choose a section, review the findings and follow the linked evidence. Lab and public-research findings do not establish a production compromise. Detailed walkthroughs, commands, sanitized screenshots and limitations remain available in the project folders.

## Reference

[Full portfolio references](portfolio-reference.md#reference)

**Author:** [James Banday](https://github.com/jbanday808) : Detection Engineer | Senior SOC Analyst | Threat Hunter | Incident Response Analyst | Cloud Security | Reverse Engineer
