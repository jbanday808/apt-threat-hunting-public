# Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Date:** December 27, 2026 (HST)  
**Outcome:** 31 techniques mapped across 10 proactive threat-hunt cases.

This investigation compares the methods considered in previous threat hunts to identify common attacker behaviors and help prioritize future security monitoring. The findings are based on documented research and authorized lab evidence, not confirmed production compromises.

## Overview

### What is proactive threat hunt correlation?

It means comparing investigations to identify patterns they have in common. For example, if three threat hunts examine unauthorized cloud account access, that behavior becomes a shared area of interest.

### What is MITRE ATT&CK Navigator?

An interactive tool that organizes known attacker behaviors into a color-coded map, making it easier to compare different threats.

### Analysis objective

Identify shared techniques, highlight monitoring priorities and retain supporting evidence from previous hunts.

## Tools and software used

| Tool | Purpose |
|---|---|
| Kali Linux | Open the ATT&CK Navigator. |
| MITRE ATT&CK Navigator | Compare and visualize threat techniques. |
| GitHub | Organize hunt documentation, layers and screenshots. |
| CSV correlation matrix | Record shared techniques and their scores. |

## Step-by-step investigation

### Step 1 – Identify the threat hunts

Four named actor or threat-cluster hunts were compared first:

- [APT29 / Midnight Blizzard](../APT29/README.md)
- [O-UNC-103 / ARTEX](../o-unc-103/README.md)
- [Storm-3429 / Ivanti ITSM](../storm-3429/README.md)
- [Patchwork / QuasarRAT](../patchwork/README.md)

Six additional campaign and malware hunts were included in the wider comparison: [ClearFake](../clearfake-amatera/README.md), [MacFinger](../macfinger-down-the-drain/README.md), [RandApp](../randapp/README.md), [HashWhisker](../hashwhisker/README.md), [RKPRootkit](../rkprootkit/README.md) and [njRAT](../njrat/README.md).

### Step 2 – Open ATT&CK Navigator

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```

**Overview:** Opens the interactive ATT&CK matrix.

Download [four individual layers](APT_4_Individual_Layers.json) and select **Open Existing Layer → Upload from local**. Each mapped technique receives 10 points per hunt.

### Step 3 – Combine the threat groups

Select **+ → Create Layer from Other Layers → Enterprise ATT&CK v20**.

Enter the score expression:

```text
a+b+c+d
```

**Overview:** Adds the scores to identify techniques shared across hunts.

![Figure 01: Combined named actor threat hunts](01_combined_apt_groups_matrix.png)

**Figure 01:** Color-coded preview of shared techniques across four named actor and cluster hunts.

[Download the combined APT layer](Combined_APT_Hunts.json)

### Step 4 – Compare all proactive threat hunts

Open [the combined layer for all 10 hunts](Combined_All_Threat_Hunts.json). A score of 40 means a technique appears in four documented hunts.

![Figure 02: Combined proactive threat hunts](02_combined_proactive_hunts_matrix.png)

**Figure 02:** Color-coded preview of techniques across the ten threat-hunt cases.

### Step 5 – Review the supporting evidence

Review the recorded results before treating a correlation as an actual threat. For example, the Storm-3429 investigation compared 26 published IP indicators against 17,023 records and found no exact matches.

![Figure 03: Storm-3429 indicator comparison](evidence/15_storm-3429_16_graph_ioc_results.png)

**Figure 03:** The indicator search returned no exact matches in the reviewed records.

[All 20 supporting screenshots and detailed investigation](detailed-correlation.md#5-evidence-screenshots)

## Summary of Findings

| Shared technique | Score | What it means |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Four hunts considered suspicious web communications. |
| T1078.004 – Cloud Accounts | 30 | Three hunts considered unauthorized cloud account use. |
| T1098.001 – Additional Cloud Credentials | 30 | Three hunts considered adding unauthorized cloud sign-in credentials. |
| T1114.002 – Remote Email Collection | 30 | Three hunts considered unauthorized email access. |

**Why it matters:** These shared behaviors help security teams decide what to monitor first. A higher score indicates more hunts considered the technique, not a more severe incident or confirmed attack. No technique was shared by all four named actor cases.

## Supporting material

- [Individual Navigator layers](layers/) — one layer per documented hunt or training case.
- [Detailed correlation and setup guide](detailed-correlation.md) — scoring, case descriptions and evidence status.
- [Screenshot gallery](detailed-correlation.md#5-evidence-screenshots) — 20 supporting screenshots.
- [Correlation matrix (CSV)](correlation-matrix.csv) · [Evidence manifest](evidence-manifest.csv).
- [Optional portfolio layer including two training controls](Combined_Portfolio_Including_Controls.json).

**Evidence note:** The matrix previews show documented hunt overlap, not confirmed malicious activity. The two training-only cases are kept separate from the ten threat cases.

## References

- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [ATT&CK Navigator usage guide](https://github.com/mitre-attack/attack-navigator/blob/main/USAGE.md)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/)

[Threat Hunt index](../README.md) · [Detection Engineering](../../detection-engineering/README.md) · [Repository home](../../README.md)
