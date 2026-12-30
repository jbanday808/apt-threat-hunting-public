[Back to concise overview](README.md)

# Threat Hunt

**What is proactive threat hunting?** Proactive threat hunting means actively searching security records for possible threats instead of waiting for an alert. For example, an analyst can review unusual sign-ins to determine whether an account may have been accessed without permission. Findings must be supported by evidence.

**How to use the portfolio:** Select a campaign or training scenario, open its step-by-step guide, and review the verified findings and limitations. For example, a cloud identity hunt examines sign-ins, while a packet-capture lab examines recorded network activity. The two methods provide different types of evidence.

[Repository home](../README.md)

**Start with the synthetic SOC walkthrough** if you have no SIEM or packet-capture tools. Use the table to choose a guide that fits the evidence you already have.

| Case | What you'll use |
| --- | --- |
| [Proactive threat hunt correlation — MITRE ATT&CK Navigator](proactive-threat-hunt-correlation/README.md) | Cross-hunt technique scoring, four named actor/cluster layers, ten threat cases, evidence matrix and screenshots. |
| [Synthetic SOC escalation](soc-escalation/README.md) | Offline example records and a written handoff. |
| [ClearFake ClickFix / ACR-Amatera](clearfake-amatera/README.md) | Saved packets, Zeek, Wireshark, and offline Suricata and YARA checks. [Report](../incident-response/clearfake-amatera/incident-report.md) · [ATT&CK mapping](clearfake-amatera/reports/mitre-attack.md) |
| [APT29 / Midnight Blizzard](APT29/README.md) | Public reporting and approved SIEM data. [Beginner Splunk walkthrough](APT29/beginner-spl-walkthrough.md) · [Public-source report](APT29/public-threat-hunt-2026-12-06.md) |
| [MacFinger ClickFix / DownTheDRAIN](macfinger-down-the-drain/README.md) | Saved macOS packet capture, extraction evidence, and Zeek setup. |
| [RandApp / DotNetAgent](randapp/README.md) | Existing Zeek and Sysmon logs in Splunk, plus separate Windows and macOS endpoint checks. |
| [HashWhisker](hashwhisker/README.md) | Existing Windows process and network logs, where available. [Report](../incident-response/hashwhisker/incident-report.md) |
| [RKPRootkit](rkprootkit/README.md) | Preserved Windows event logs and optional Splunk comparisons. |
| [Defender email investigation](defender-email-awareness/README.md) | A harmless lab email or a sample CSV. [Proactive hunt](defender-email-awareness/proactive-threat-hunt.md) |
| [O-UNC-103 / ARTEX identity hunt](o-unc-103/README.md) | Microsoft Entra and Defender Advanced Hunting KQL with sanitized lab screenshots. [Report](../incident-response/o-unc-103/incident-report.md) · [ATT&CK](o-unc-103/mitre-attack/README.md) · [Mitigations](../incident-response/o-unc-103/mitigations/README.md) · [Incident response](../incident-response/o-unc-103/incident-response.md) |
| [Storm-3429 / Ivanti ITSM](storm-3429/README.md) | Microsoft Entra, Defender Advanced Hunting, Sentinel and Azure; 30 KQL searches and 35 evidence figures. [Report](../incident-response/storm-3429/incident-report.md) · [ATT&CK](storm-3429/mitre-attack/README.md) · [Incident response](../incident-response/storm-3429/incident-response.md) |
| [Patchwork / QuasarRAT](patchwork/README.md) | Ghidra, local Windows monitoring, YARA and eight Defender KQL searches. [Incident report](../incident-response/patchwork/incident-report.md) · [ATT&CK](patchwork/mitre-attack/README.md) |
| [njRAT](njrat/README.md) | Static indicators, SPL and coverage verification. |

Search approved evidence only. Check coverage before interpreting an empty search, and corroborate any match before claiming compromise.
