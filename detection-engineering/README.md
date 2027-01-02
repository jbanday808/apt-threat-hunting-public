# Detection Engineering

[Repository home](../README.md)

**What is detection engineering?** Creating and validating rules that identify suspicious activity.

## Detection engineering portfolio

| Focus | Reference |
|---|---|
| Fundamentals | [HTB Detection Engineering Cheat Sheet](detection-engineering-cheat-sheet/README.md) (29/29 completed) |
| SPL | [35 linked SPL queries](spl-query-catalog.md) |
| Alert tuning | [Eight-step review model](detection-engineering-cheat-sheet/README.md#20-alert-fine-tuning--from-initial-alert-to-continuous-review) |
| Threat correlation | [ATT&CK Navigator](../threat-hunt/proactive-threat-hunt-correlation/README.md) |
| Defender triage | [Cases 2–5](../incident-response/README.md) |

## Featured engineering projects

- [AI-powered EKS threat detection](https://github.com/jbanday808/ai-powered-threat-detection-platform)
- [AI threat hunt agent with human review](https://github.com/jbanday808/ai-threat-hunt-agent-foundry)
- [Enterprise EKS security](https://github.com/jbanday808/enterprise-eks-security-platform) · [AWS Zero Trust](https://github.com/jbanday808/aws-zero-trust-architecture)

## Start here – Detection planning

Validate telemetry → choose a detection → review results → document limitations.

## Step-by-step guides

| Guide | Focus |
|---|---|
| [Intro to Dynamic Analysis with WinDbg (HTB)](intro-to-dynamic-analysis-windbg/README.md) | Windows debugging, TTD replay, memory investigation, and evidence correlation |
| [Process Injection Attacks and Detection (HTB, 31/31 completed)](process-injection-attacks-and-detection/README.md) | Windows process and memory telemetry, defensive investigation, final skills assessment, and troubleshooting |
| [Patchwork / QuasarRAT](patchwork/README.md) | YARA and Defender KQL |
| [WannaCry](wannacry/README.md) | YARA and SPL |
| [BLINDINGCAN](blindingcan/README.md) | Published-research indicators |
| [APT29](APT29/queries/README.md) | SPL and KQL |
| [ClearFake / ACR-Amatera](clearfake-amatera/README.md) | Recorded network evidence |
| [O-UNC-103](o-unc-103/queries/README.md) | Identity KQL |
| [Storm-3429](storm-3429/queries/README.md) | Cloud identity monitoring |
| [HashWhisker](hashwhisker/rules/hashwhisker_exact.yar) | Exact-file rule |
| [njRAT](njrat/rules/README.md) | Rule validation |

[Detailed project metrics and references](section-reference.md).

Lab examples distinguish tested results from planned searches; no production deployment claim.
