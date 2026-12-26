# Cybersecurity Portfolio: Threat Hunt, Digital Forensics, and Malware

Practical guides for investigating security alerts, preserving evidence, and testing detections. Each case separates what the evidence shows from what it cannot prove.

[Threat Hunt](threat-hunt/README.md) · [Digital Forensics](digital-forensics/README.md) · [Malware Analysis](malware/README.md)

## Investigation disciplines

| Section | What you'll learn |
|---|---|
| [Static Analysis](static-analysis/README.md) | Examine files without running them. |
| [Reverse Engineering](reverse-engineering/README.md) | Understand compiled programs using Ghidra and IDA Pro. |
| [Dynamic Analysis](dynamic-analysis/README.md) | Review recorded endpoint activity and harmless monitoring exercises. |
| [Detection Engineering](detection-engineering/README.md) | Create and validate defensive rules and searches. |
| [Incident Response](incident-response/README.md) | Document findings, assess scope and coordinate response. |


Each discipline contains the original detailed guides, rules or reports. Case overviews, shared evidence and case-specific supporting materials remain grouped by investigation. Old Markdown paths contain links to the new locations.

## Start here

| If you want to… | Start with | What you need |
| --- | --- | --- |
| Practice an investigation without a lab | [Synthetic SOC walkthrough](threat-hunt/soc-escalation/README.md) | Read the example evidence and handoff. Python is optional. |
| Hunt through a saved network capture | [ClearFake ClickFix](threat-hunt/clearfake-amatera/README.md) | A Linux lab, the published capture, Zeek and Wireshark. Suricata and YARA are used for the detection checks. |
| Learn Splunk searches | [First proactive hunt in Splunk](threat-hunt/APT29/beginner-spl-walkthrough.md) | A Splunk lab. Start with the built-in practice data; forwarding is not required for the first exercise. |
| Recover and verify a known file | [Linux cron forensic lab](digital-forensics/linux-dfir-cron/README.md) | A Kali lab and The Sleuth Kit. The guide creates synthetic evidence. |
| Inspect malware evidence without running it | [Malware analysis guides](malware/README.md) | Start by reading the documented static findings. No malware sample is needed to read them or run the separate RKPRootkit monitoring control. |

Case overviews use five labels: **Goal**, **Setup**, **What you did**, **What you found**, and **What you’d do differently**. Open the linked walkthrough for commands, queries, and evidence.

Work through one guide at a time. Use only authorized data, compare your output with the expected result, and record any missing coverage as **not assessed**. Never visit published indicators or upload private logs, raw evidence, or malware to GitHub.

## Proactive Threat Hunting and Digital Forensics

- [Storm-3429 / Ivanti ITSM cloud identity hunt](threat-hunt/storm-3429/README.md) — Defender and Sentinel KQL, 35 sanitized evidence figures, Azure resource review and incident response. Completed scoped hunt; no compromise confirmed, overall inconclusive.

- [APT29 / Midnight Blizzard](threat-hunt/APT29/README.md): Public-source research with SPL, KQL, and separate lab validation. Local exposure was not assessed. [Findings](threat-hunt/APT29/public-threat-hunt-2026-12-06.md)
- [HashWhisker](threat-hunt/hashwhisker/README.md): Search existing Windows telemetry for one exact checksum and check whether network coverage is available.
- [Windows disk and memory forensics](digital-forensics/windows-dfir/README.md): Verify a practice image, then find a known process in a separate RAM capture.

## RKPRootkit training case

[Digital forensics](digital-forensics/rkprootkit/README.md) · [Static analysis and Windows monitoring](malware/rkprootkit/README.md) · [Proactive threat hunt](threat-hunt/rkprootkit/README.md)

Compare file identification, Defender quarantine, and evidence of a driver load. The lab did not confirm a driver load or compromise.

## Separate lab case studies

[ClearFake ClickFix](threat-hunt/clearfake-amatera/README.md) · [njRAT](threat-hunt/njrat/README.md) · [Linux forensics cheat sheet](digital-forensics/linux-forensics-cheat-sheet/README.md) · [Defender email investigation](threat-hunt/defender-email-awareness/README.md)

## Reference

[APT29 query desk](detection-engineering/APT29/queries/README.md) · [Splunk setup](threat-hunt/APT29/setup-guide.md) · [Troubleshooting](threat-hunt/APT29/troubleshooting-runbook.md) · [Briefing and runbook](threat-hunt/APT29/deliverables/README.md)

**James Banday** · Threat Hunting, Detection Engineering, and Incident Response
