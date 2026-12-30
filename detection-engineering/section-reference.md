[Back to concise overview](README.md)

# Detection Engineering

[Repository home](../README.md)

**What is detection engineering?** Detection engineering means creating and testing rules that help identify suspicious files or activity. For example, an analyst can use YARA to find a known file fingerprint or KQL to search recorded endpoint events.

## Detection engineering portfolio

**Skills demonstrated:** Splunk SPL, Microsoft Sentinel KQL, Sysmon, ATT&CK mapping, threat-informed detection, alert fine-tuning, log source validation, endpoint and cloud investigation, Python automation, and Git-based security workflows.

| Focus area | What the portfolio demonstrates |
|---|---|
| SIEM and log ingestion | [SPL query catalog](spl-query-catalog.md) — 35 independently checked file links for source inventory, ingestion, field visibility, endpoint, network and cloud identity review. |
| Detection tuning and validation | [Eight-step alert review model](detection-engineering-cheat-sheet/README.md#20-alert-fine-tuning--from-initial-alert-to-continuous-review) — baseline and revised searches, fictional before-and-after measures, controls, approval and rollback. |
| Threat-informed monitoring | [ATT&CK correlation](../threat-hunt/proactive-threat-hunt-correlation/README.md) — organize documented behaviors across ten threat hunts. |
| EDR, endpoint and identity triage | [Patchwork KQL](patchwork/kql/README.md) and [Storm-3429 cloud identity queries](storm-3429/queries/README.md) — record coverage and limitations alongside findings. |
| Incident response and reporting | [Synthetic SOC escalation](../threat-hunt/soc-escalation/README.md) — review, prioritize and document a case with read-only Python support and analyst approval. |

**Evidence boundary:** Portfolio work reflects authorized practical training, public research, fictional examples and documented lab validation. Planned or unrun searches are marked in the linked guides. Production results, private employer rules, compliance authorizations and measured MTTR improvements are not claimed.

## Featured engineering projects

| GitHub project | What it demonstrates |
|---|---|
| [AI-Powered EKS Threat Hunting & Cloud Incident Response](https://github.com/jbanday808/ai-powered-threat-detection-platform) | Documented portfolio lab with AWS EKS, GuardDuty, Falco, Python triage, five GitHub Actions workflows, three automated tests, three sample alerts, and eight incident-report examples. |
| [AI Threat Hunting Agent – Microsoft Foundry](https://github.com/jbanday808/ai-threat-hunt-agent-foundry) | Azure AI Search, Python, Sentinel and Defender XDR. Four reviewable KQL queries, fourteen prompt scenarios and human-analyst review; ten passed checks apply to the original knowledge assistant. |
| [Enterprise Kubernetes Security Platform on Amazon EKS](https://github.com/jbanday808/enterprise-eks-security-platform) | Portfolio implementation of Terraform, AWS VPC/IAM, CloudWatch, CloudTrail, GuardDuty, Security Hub and GitHub Actions. |
| [AWS Zero Trust Architecture](https://github.com/jbanday808/aws-zero-trust-architecture) | Cloud networking, encrypted services, centralized auditing and security findings in a portfolio architecture. |

**Why it matters:** Reliable telemetry provides a foundation for actionable detections. Version-controlled changes, validation and clear incident reports help engineers and analysts work together. AI-assisted investigation supports human decisions; it does not replace human review or establish an incident by itself.

## Start here – Detection planning

[Detection Engineering Cheat Sheet](detection-engineering-cheat-sheet/README.md) — beginner-friendly command reference for public threat research, ATT&CK mapping, Windows telemetry, benign analysis exercises and [Ghidra debugger setup](../troubleshooting/detection-engineering/detection-engineering-cheat-sheet/debugger-setup.md). Completed 29/29 sections; living defensive study reference.

[Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator](../threat-hunt/proactive-threat-hunt-correlation/README.md) — compare common behaviors across 10 threat hunts with one ready-to-use matrix and a [Python correlation script](../threat-hunt/proactive-threat-hunt-correlation/correlate_hunts.py).

**Why it matters:** Correlation helps analysts choose what to monitor before creating detection rules. For example, a shared web communication technique can guide a review of network logs. A match is a lead, not proof of compromise.

**Recommended workflow:** Compare techniques → check available security records → choose a detection guide below → validate the results.

## Step-by-step guides

| Investigation | What the analyst did |
|---|---|
| [Defender XDR lab alert triage](../incident-response/defender-lab-alert-triage/incident-report.md) | Reviewed 40 alerts and 69/69 prevented file evidence records; documented evidence-led tuning and containment validation. |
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
