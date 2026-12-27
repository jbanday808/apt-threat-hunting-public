# Detection Engineering

[Repository home](../README.md)

**What is detection engineering?** Detection engineering means creating and testing rules that help identify suspicious files or activity. For example, an analyst can use YARA to find a known file fingerprint or KQL to search recorded endpoint events.

## Step-by-step guides

| Investigation | What the analyst did |
|---|---|
| [Cross-APT ATT&CK correlation](../threat-hunt/proactive-threat-hunt-correlation/README.md) | Compare documented detection-relevant techniques, source coverage and evidence gaps across proactive hunts. |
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
