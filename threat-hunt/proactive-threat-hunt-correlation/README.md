# Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Date:** December 27, 2026 (HST)  
**Outcome:** 31 techniques mapped across 10 proactive threat hunts.

This investigation compares previous threat hunts to identify common attacker behaviors and help prioritize security monitoring. It does not establish a confirmed compromise.

## Overview

### What is proactive threat hunt correlation?

Comparing investigations to identify shared patterns. For example, several hunts may examine suspicious web communications.

### What is MITRE ATT&CK Navigator?

An interactive, color-coded map of known attacker behaviors.

### Analysis objective

Combine all 10 threat hunts into one matrix and identify shared techniques.

## Tools and software used

| Tool | Purpose |
|---|---|
| Kali Linux or web browser | Access the Navigator. |
| MITRE ATT&CK Navigator | Visualize shared techniques. |
| GitHub | Store the ready-to-use layer and evidence. |

## Step-by-step investigation

### Step 1 – Identify the threat hunts

The combined layer includes four named actor or cluster hunts: [APT29](../APT29/README.md), [O-UNC-103](../o-unc-103/README.md), [Storm-3429](../storm-3429/README.md) and [Patchwork](../patchwork/README.md), plus six campaign or malware cases: [ClearFake](../clearfake-amatera/README.md), [MacFinger](../macfinger-down-the-drain/README.md), [RandApp](../randapp/README.md), [HashWhisker](../hashwhisker/README.md), [RKPRootkit](../rkprootkit/README.md) and [njRAT](../njrat/README.md).

### Step 2 – Open ATT&CK Navigator

Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) in any web browser, or run from Kali:

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```

**Overview:** Opens the interactive matrix.

### Step 3 – Load all 10 hunts at once

Download the [combined Navigator layer](Combined_All_Threat_Hunts.json) using GitHub's **Download raw file** button. In Navigator, select **Open Existing Layer → Upload from local** and choose the downloaded JSON file.

**Overview:** Loads all 10 hunts with scores already calculated. No manual scoring or merging is required.

### Step 4 – Review the correlation

Sort the techniques by score (highest first). Each hunt contributes 10 points to a mapped technique.

![Figure 02: Combined proactive threat hunts](02_combined_proactive_hunts_matrix.png)

**Figure 02:** Matrix preview showing the shared techniques across all 10 hunts. Green (40) indicates four hunts; yellow (30) indicates three.

### Step 5 – Review the supporting evidence

Confirm findings against the source hunts and their evidence before declaring an incident.

![Figure 03: Storm-3429 indicator comparison](evidence/15_storm-3429_16_graph_ioc_results.png)

**Figure 03:** Storm-3429's indicator search found no exact matches in the reviewed records.

[View all 20 supporting screenshots](detailed-correlation.md#5-evidence-screenshots)

## Summary of Findings

| Shared technique | Score | Meaning |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Suspicious web communications considered in four hunts. |
| T1078.004 – Cloud Accounts | 30 | Unauthorized account access considered in three hunts. |
| T1098.001 – Additional Cloud Credentials | 30 | Unauthorized credentials considered in three hunts. |
| T1114.002 – Remote Email Collection | 30 | Unauthorized email access considered in three hunts. |

**Why it matters:** Shared techniques help analysts prioritize monitoring. Scores indicate common hunt topics, not attack severity or confirmed compromise.

## Supporting material

- [Ready-to-use combined layer](Combined_All_Threat_Hunts.json) · [Individual layers](layers/).
- [Optional manual layer comparison](detailed-correlation.md#1-open-the-four-named-actor-layers) · [20 evidence screenshots](detailed-correlation.md#5-evidence-screenshots).
- [CSV correlation matrix](correlation-matrix.csv) · [Evidence manifest](evidence-manifest.csv).
- [All 12 portfolio cases, including two training-only exercises](Combined_Portfolio_Including_Controls.json).

## References

- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [Navigator usage guide](https://github.com/mitre-attack/attack-navigator/blob/main/USAGE.md)

[Threat Hunt index](../README.md) · [Detection Engineering](../../detection-engineering/README.md) · [Repository home](../../README.md)
