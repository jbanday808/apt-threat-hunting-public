# Detection Engineering

[Repository home](../README.md)

**What is detection engineering?** Detection engineering means creating and testing rules that help identify suspicious files or activity. For example, an analyst can use YARA to find a known file fingerprint or KQL to search recorded endpoint events.

## Start here – Detection planning

[Detection Engineering Cheat Sheet](detection-engineering-cheat-sheet/README.md) — beginner-friendly command reference for public threat research, ATT&CK mapping, Windows telemetry, benign analysis exercises and [Ghidra debugger setup](../troubleshooting/detection-engineering/detection-engineering-cheat-sheet/debugger-setup.md). Study reference in progress.

[Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator](../threat-hunt/proactive-threat-hunt-correlation/README.md) — compare common behaviors across 10 threat hunts with one ready-to-use matrix and a [Python correlation script](../threat-hunt/proactive-threat-hunt-correlation/correlate_hunts.py).

**Why it matters:** Correlation helps analysts choose what to monitor before creating detection rules. For example, a shared web communication technique can guide a review of network logs. A match is a lead, not proof of compromise.

**Recommended workflow:** Compare techniques → check available security records → choose a detection guide below → validate the results.

## Step-by-step guides

| Investigation | What the analyst did |
|---|---|
| [Patchwork / QuasarRAT](patchwork/README.md) | Exact-sample YARA rule and Microsoft Defender KQL. |
| [WannaCry](wannacry/README.md) | YARA and SPL detection examples. |
| [BLINDINGCAN research analyzer](blindingcan/README.md) | Published-research indicators and defensive query guidance. |
| [APT29 query desk](APT29/queries/README.md) | SPL and KQL hunting queries. |
| [ClearFake / ACR-Amatera](clearfake-amatera/README.md) | Network and file detection using saved training evidence. |
| [O-UNC-103 / ARTEX](o-unc-103/queries/README.md) | Microsoft identity and endpoint KQL. |
| [Storm-3429](storm-3429/queries/README.md) | Microsoft Graph, application sign-in and Azure KQL. |
| [HashWhisker](hashwhisker/rules/hashwhisker_exact.yar) | Exact-sample YARA rule. |
| [njRAT](njrat/rules/README.md) | YARA rule, static indicators and validation. |

**How to use this section:** Open a guide to find its commands, evidence, findings and limitations. Detailed guides are organized by discipline; shared evidence and case overviews remain available in the original case folders.
