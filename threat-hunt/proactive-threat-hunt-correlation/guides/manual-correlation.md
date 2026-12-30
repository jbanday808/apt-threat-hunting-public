# Manual Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Date:** December 27, 2026 (HST)  
**Outcome:** Recreate the correlation across 10 threat hunts and compare 31 unique techniques.

This optional walkthrough teaches analysts to create individual layers and combine their scores. For the quickest method, use the [ready-made combined layer and beginner guide](../README.md).

## Overview

**What is a layer?** A layer is a separate ATT&CK matrix that records techniques relevant to one investigation. Combining layers reveals shared behaviors.

**Scoring:** Give a technique 10 points in each hunt where it was mapped. A combined score of 40 means four hunts considered that technique, not four confirmed attacks.

## Tools and software used

| Tool | Purpose |
|---|---|
| MITRE ATT&CK Navigator | Create, score and combine layers. |
| GitHub correlation matrix | Identify the exact technique IDs for each hunt. |

## Step-by-step investigation

### Step 1 – Open ATT&CK Navigator

Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) or run from Kali:

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```

**Overview:** Opens the interactive matrix.

### Step 2 – Create your first new layer (APT29)

1. Click **Create New Layer**.
2. Click **Enterprise ATT&CK** (not Mobile or ICS). Use **More Options** to choose version 20 if necessary.
3. Under **Layer Controls → Layer Information**, name the layer **APT29 / Midnight Blizzard**.
4. Under **Selection Controls → Selection Behavior**, enable **Select techniques across tactics**, and disable **Select sub-techniques with parent**. This selects the same technique across columns without selecting unrelated techniques.

**Overview:** Creates the first matrix and names it APT29.

<img src="../diagrams/apt29-layer-setup-large-text.svg" alt="Figure 01A: Readable guide to creating the first APT29 Enterprise layer" width="600">

[Open full-size diagram](../diagrams/apt29-layer-setup-large-text.svg)

**Figure 01A:** Simplified view of the layer information, with the name, Enterprise domain and version 20. [Actual Navigator screenshot](../screenshots/01_apt29_first_layer.png). The blue outlines in the actual screenshot show selected cells, not verified scores. Before scoring, clear any selections from the full group profile and select only the eight APT29 technique IDs listed in Step 4.

### Step 3 – Select and score the mapped techniques

1. Under **Selection Controls**, open **Search & Multiselect** (magnifying glass).
2. Enable the ATT&CK ID search field in **Search Settings** if needed.
3. Search for `T1078.004`. Under **Techniques**, select only the exact ID, **Cloud Accounts**. Do not select an entire Threat Group profile; that could include techniques outside this hunt.
4. Repeat the search and select each of the other seven APT29 IDs in the table below. The selection buttons add techniques to the existing selection.
5. With those techniques selected, click **Technique Controls** (upper-right). Click the **Score** (bar-chart icon) dropdown, type `10` in the score field and press **Enter**. Selected technique cells change color.
6. Hover over a selected cell to confirm the score is 10. Expand annotated sub-techniques if a scored technique is hidden.
7. Click **Save Layer → Download single layer as JSON**. Save as `APT29.json`.

**Overview:** Assigns 10 points to each of the eight techniques mapped to APT29.

<img src="../diagrams/score-control-large-text.svg" alt="Figure 01B: Large-text guide to entering a score of 10" width="600">

[Open full-size diagram](../diagrams/score-control-large-text.svg)

**Figure 01B:** Simplified, large-text illustration of the scoring control. [Annotated Navigator screenshot](../screenshots/02_apt29_scored_techniques.png) · [Original screenshot](../screenshots/02_apt29_scored_techniques_original.png). The actual screenshot demonstrates the control using a broader APT29 profile. To reproduce this correlation, score only the eight case-specific IDs in Step 4. If the broader profile has already been scored, start with a blank layer or clear the unwanted annotations before continuing.

### Step 4 – Create the remaining nine layers

Click the **+** tab, select **Create New Layer → Enterprise ATT&CK v20**, then repeat Steps 2–3 for each row. Open only the first four layers at first; create the other six after saving the first combined result.

| No. | Threat hunt | ATT&CK IDs to select | Mapped IDs |
|---:|---|---|---:|
| 1 | [APT29 / Midnight Blizzard](../../APT29/README.md) | `T1078.004`, `T1098.001`, `T1098.005`, `T1114.002`, `T1189`, `T1528`, `T1539`, `T1550.004` | 8 |
| 2 | [O-UNC-103 / ARTEX](../../o-unc-103/README.md) | `T1078.004`, `T1098.001`, `T1098.003`, `T1114.002`, `T1550.001` | 5 |
| 3 | [Storm-3429 / Ivanti ITSM](../../storm-3429/README.md) | `T1069.003`, `T1078.004`, `T1087.004`, `T1098.001`, `T1114.002`, `T1119`, `T1199`, `T1552.008`, `T1555.006`, `T1580` | 10 |
| 4 | [Patchwork / QuasarRAT](../../patchwork/README.md) | `T1053.005`, `T1204.002` | 2 |
| 5 | [ClearFake ClickFix / ACR-Amatera](../../clearfake-amatera/README.md) | `T1041`, `T1059.001`, `T1071.001`, `T1102.001`, `T1105`, `T1204.004` | 6 |
| 6 | [MacFinger / DownTheDRAIN](../../macfinger-down-the-drain/README.md) | `T1041`, `T1071.001`, `T1105`, `T1204.004` | 4 |
| 7 | [RandApp / DotNetAgent](../../randapp/README.md) | `T1053.005`, `T1204.004`, `T1543.001`, `T1574.001` | 4 |
| 8 | [HashWhisker](../../hashwhisker/README.md) | `T1071.001` | 1 |
| 9 | [RKPRootkit](../../rkprootkit/README.md) | `T1014`, `T1068`, `T1543.003` | 3 |
| 10 | [njRAT](../../njrat/README.md) | `T1041`, `T1059.001`, `T1071.001`, `T1547.001` | 4 |

**Important:** Score only the IDs in each row at 10. Do not score the same technique's parent unless it is listed. The [CSV matrix](../data/correlation-matrix.csv) provides the evidence status for each ID.

**Easiest method:** Open [All_10_Individual_Layers.json](../navigator-layers/All_10_Individual_Layers.json) using **Open Existing Layer → Upload from local** with no other layers open. All ten pre-scored layer tabs load in one import. For manual combining, close the source tabs and import the [four pre-scored actor layers](../navigator-layers/APT_4_Individual_Layers.json) and [six pre-scored campaign/malware layers](../navigator-layers/Campaign_Malware_6_Individual_Layers.json) in separate batches. Then continue to Step 5.

### Step 5 – Combine the first four layers

1. Keep APT29, O-UNC-103, Storm-3429 and Patchwork open in the same Navigator browser tab.
2. Click the **+** tab and expand **Create Layer from Other Layers**.
3. Select **Enterprise ATT&CK v20** under **Domain**. Yellow letters identify the existing layers.
4. Enter the following in **Score Expression**, using the actual displayed letters:

```text
a+b+c+d
```

5. Leave other inheritance fields blank and click **Create**.
6. Name the result **Batch 1 – Four Actor Hunts** and save it as `Batch_1_Four_Actor_Hunts.json`.
7. Close the four original tabs and the saved Batch 1 tab before starting Batch 2.

**Overview:** Adds the scores from the four named actor or cluster hunts. A technique contained in three hunts scores 30.

<img src="../diagrams/four-actor-hunts-large-text.svg" alt="Figure 01: Large-text view of all 19 techniques in the four named actor hunts" width="600">

[Open full-size diagram](../diagrams/four-actor-hunts-large-text.svg)

**Figure 01:** Large-text view of the same 19 mapped techniques and their scores, ordered highest first. The top shared score is 30. [Original Navigator-style matrix preview](../screenshots/01_combined_apt_groups_matrix.png).

### Step 6 – Combine the other six layers

1. Create or import the six campaign and malware layers: ClearFake, MacFinger, RandApp, HashWhisker, RKPRootkit and njRAT.
2. Click **+ → Create Layer from Other Layers → Enterprise ATT&CK v20**.
3. Enter the score expression (adjust letters if Navigator shows different ones):

```text
a+b+c+d+e+f
```

4. Click **Create**, name the result **Batch 2 – Six Campaign and Malware Hunts**, and save it as `Batch_2_Six_Threat_Hunts.json`.
5. Close the six original tabs and the saved Batch 2 tab.

**Overview:** Combines the remaining six hunts. Splitting the work keeps the session within Navigator's ten-active-layer limit.

### Step 7 – Combine all ten hunts

1. Open **Open Existing Layer → Upload from local** and load the saved Batch 1 JSON.
2. Click **+ → Open Existing Layer → Upload from local** and load Batch 2.
3. With only the two combined batches open, click **+ → Create Layer from Other Layers**.
4. Select **Enterprise ATT&CK v20**.
5. Enter the sum of the two displayed layer variables:

```text
a+b
```

6. Click **Create**. Name the final layer **Combined 10 Proactive Threat Hunts**.

**Overview:** Adds both batch totals together. The result includes all ten hunts without exceeding the layer limit.

**Tip:** Do not add the original source layers again; that would count them twice.

### Step 8 – Verify the correlation

1. Under **Layer Controls**, sort the techniques by score (descending). Expand annotated sub-techniques.
2. Optional: Under **Color Setup → Scoring Gradient**, set low value 10 and high value 40. The score, not the color, is the source of truth.
3. Under **Command and Control**, find **T1071.001 – Web Protocols** and hover over it. Its expected score is **40**.
4. Under **Initial Access**, **Persistence** or **Collection**, verify the three shared cloud techniques below.

<img src="../diagrams/ten-proactive-hunts-large-text.svg" alt="Figure 02: Large-text view of all 31 techniques in the ten proactive threat hunts" width="600">

[Open full-size diagram](../diagrams/ten-proactive-hunts-large-text.svg)

**Figure 02:** Large-text view of the final 31 mapped techniques and their scores, ordered highest first. The scores match the [ready-made combined layer](../navigator-layers/Combined_All_Threat_Hunts.json), which also includes evidence notes and links. [Original Navigator-style matrix preview](../screenshots/02_combined_proactive_hunts_matrix.png).

## Summary of Findings

| Shared technique | Score | Meaning |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Four hunts considered suspicious web communications. |
| T1078.004 – Cloud Accounts | 30 | Three hunts considered unauthorized cloud account access. |
| T1098.001 – Additional Cloud Credentials | 30 | Three hunts considered unauthorized cloud credentials. |
| T1114.002 – Remote Email Collection | 30 | Three hunts considered unauthorized email collection. |

**Why it matters:** These shared techniques can guide monitoring priorities. A higher score does not mean a confirmed attack or higher severity.

### Step 9 – Save and document your results

Save the final layer as `combined_10_proactive_threat_hunts.json`. Capture these suggested screenshots:

| Screenshot | What to capture |
|---|---|
| `01_apt29_first_layer.png` | The first APT29 Enterprise layer (example above). |
| `02_apt29_scored_techniques.png` | Selected APT29 techniques assigned score 10. |
| `03_batch1_score_expression.png` | Four-layer score expression. |
| `04_batch2_score_expression.png` | Six-layer score expression. |
| `05_combined_hunts_score_expression.png` | Two batch totals combined. |
| `06_combined_10_threat_hunts.png` | Final matrix and legend. |
| `07_web_protocols_score_40.png` | Hover over T1071.001 to show score 40. |

## Troubleshooting

| Issue | Fix |
|---|---|
| **Create** is greyed out | Confirm all source tabs are open in the same Navigator session, same Enterprise version, and that yellow letters appear in the expression. |
| Score is missing | Select the exact ID; expand sub-techniques and confirm the score was applied. |
| Too many layers | Save and close the original tabs after each batch. |
| Score is too high | Ensure you combined only two batch totals, not both totals and their original layers. |
| Scores match but colors differ | Set the scoring gradient or compare the numerical scores. |

## Supporting material

- [Ready-made beginner walkthrough](../README.md) · [Individual layer JSON files](../layers/).
- [Correlation matrix](../data/correlation-matrix.csv) · [Detailed evidence](detailed-correlation.md#5-evidence-screenshots).
- [Combined layer for all ten hunts](../navigator-layers/Combined_All_Threat_Hunts.json).

## References

- [Official MITRE ATT&CK Navigator usage guide](https://github.com/mitre-attack/attack-navigator/blob/main/USAGE.md)

[Threat Hunt index](../../README.md) · [Return to the main correlation guide](../README.md)
