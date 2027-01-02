# Complete Step-by-Step Correlation Walkthrough | MITRE ATT&CK Navigator

[Back to the concise correlation overview](../README.md)

**Author:** James Banday  
**Original baseline:** December 27, 2026 (HST)  
**Updated:** January 1, 2027 (HST)\
**Outcome:** 40 unique techniques mapped across 13 investigations (10 proactive threat hunts, SOC337, SOC343 and SOC220). The original 10-hunt baseline remains available with 31 techniques.

This investigation compares previous threat hunts to identify common attacker behaviors and help prioritize security monitoring. It does not establish a confirmed compromise.

## Overview

### What is proactive threat hunt correlation?

Comparing investigations to identify shared patterns. For example, several hunts may examine suspicious web communications.

### What is MITRE ATT&CK Navigator?

An interactive, color-coded map of known attacker behaviors. For example, if four threat hunts examine suspicious web communications, Navigator can highlight that shared behavior to help analysts decide what to monitor.

### Analysis objective

Compare the ten proactive threat hunts, SOC337, SOC343 and SOC220 in one matrix to identify shared techniques, while preserving the original ten-hunt baseline and the separate Defender review.

## Project folders

| Folder | Purpose |
|---|---|
| [Navigator layers](../navigator-layers/) | Downloadable combined and batch JSON files. |
| [Individual layers](../layers/) | Original case mappings used by Python. |
| [Guides](../guides/) | Detailed evidence and manual correlation walkthroughs. |
| [Data](../data/) | Correlation matrix and evidence manifest. |
| [Screenshots](../screenshots/) | Matrix previews and practice screenshots. |
| [Defender Cases 2–5](../defender-cases-2-5/) | Separate incident review and Navigator layer. |
| [SOC Range incidents](../soc-range/README.md) | Reviewed SOC337, SOC343 and SOC220 mappings and optional combined 13-investigation layer. |

## Tools and software used

| Tool | Purpose |
|---|---|
| Kali Linux or web browser | Access the Navigator. |
| MITRE ATT&CK Navigator | Visualize shared techniques. |
| GitHub | Store the ready-to-use layer and evidence. |

## Step-by-step investigation

### Step 1 – Identify the threat hunts

The combined layer includes four named actor or cluster hunts: [APT29](../../APT29/README.md), [O-UNC-103](../../o-unc-103/README.md), [Storm-3429](../../storm-3429/README.md) and [Patchwork](../../patchwork/README.md), plus six campaign or malware cases: [ClearFake](../../clearfake-amatera/README.md), [MacFinger](../../macfinger-down-the-drain/README.md), [RandApp](../../randapp/README.md), [HashWhisker](../../hashwhisker/README.md), [RKPRootkit](../../rkprootkit/README.md) and [njRAT](../../njrat/README.md).

The latest combined view adds [SOC337 – Lazarus phishing investigation](../../../incident-response/soc337-lazarus-phishing/incident-report.md), [SOC343 – WinRAR zero-day investigation](../../../incident-response/soc343-winrar-zero-day/incident-report.md), and [SOC220 – Big Head ransomware](../../../incident-response/soc220-big-head-ransomware/incident-report.md), simulated True Positive incidents with six, six and four reviewed mappings respectively.

### Step 2 – Download the ready-made layer

1. Open [Combined_Threat_Hunts_and_SOC_Range.generated.json](../navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json).
2. Click GitHub's **Download raw file** button (download icon).
3. Save the `.json` file in your Downloads folder.

**Overview:** The latest layer contains 40 mapped techniques, scores and evidence links for 13 investigations. For the earlier ten proactive hunts alone, use [Combined_All_Threat_Hunts.json](../navigator-layers/Combined_All_Threat_Hunts.json) (31 techniques).

### Step 3 – Open MITRE ATT&CK Enterprise Navigator

Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) in any web browser, or run this command from Kali:

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```

**Overview:** Opens the interactive ATT&CK matrix. No account or software installation is required.

### Step 4 – Create the combined correlation

1. Select **Open Existing Layer**. If another layer is open, click **+** to open a new tab.
2. Click **Upload from local**.
3. Select `Combined_Threat_Hunts_and_SOC_Range.generated.json` from Downloads and click **Open**.
4. Confirm the tab is named **Combined threat hunts and SOC Range — 13 investigations** and the Enterprise matrix is displayed.

**Overview:** Loads the 13 investigations into a single layer with scores already calculated. No manual scoring or merging is required.

#### Optional baseline method: Open all 10 proactive-hunt layers at once

1. Download [All_10_Individual_Layers.json](../navigator-layers/All_10_Individual_Layers.json) using GitHub's **Download raw file** button.
2. Close any existing layers in Navigator, then select **Open Existing Layer → Upload from local**.
3. Open the downloaded file. All ten individual hunt tabs open with their technique scores already set to 10.

**Overview:** One import replaces creating and scoring ten separate layers manually. To view the final correlation, close the source tabs and upload [Combined_All_Threat_Hunts.json](../navigator-layers/Combined_All_Threat_Hunts.json).

**Want to combine the layers yourself?** Import the [four actor layers](../navigator-layers/APT_4_Individual_Layers.json) first and the [six campaign/malware layers](../navigator-layers/Campaign_Malware_6_Individual_Layers.json) second. Combine each batch, save and close its tabs, then combine the two saved totals. This avoids Navigator's ten-active-layer limit. Follow the [manual ten-layer walkthrough](../guides/manual-correlation.md#step-5--combine-the-first-four-layers).

#### Optional: Creating and scoring the first APT29 layer

1. Select **Create New Layer → Enterprise ATT&CK v20**. Name the layer **APT29** under Layer Controls.

![Figure 01A: Creating the first APT29 layer](../screenshots/01_apt29_first_layer.png)

**Figure 01A:** APT29 layer created under Enterprise ATT&CK v20.

2. Select the mapped techniques, open **Technique Controls → Score** (bar-chart icon), enter `10` and press **Enter**.

![Figure 01B: Assigning a score of 10](../screenshots/02_apt29_scored_techniques.png)

**Figure 01B:** The yellow outline and red arrow identify the Score field set to 10. The colored cells show the scored techniques. [Original screenshot](../screenshots/02_apt29_scored_techniques_original.png).

**Note:** These screenshots demonstrate the controls using a broader APT29 profile. To reproduce the portfolio correlation, score only the eight case-specific APT29 technique IDs in the [manual guide](../guides/manual-correlation.md#step-4--create-the-remaining-nine-layers).

### Step 5 – Read and verify the correlation

1. Under **Layer Controls**, use the sorting button to sort by descending score (highest first).
2. If necessary, expand annotated sub-techniques to reveal the colored cells.
3. Open the **legend** at the bottom-right of the matrix.

| Color | Score | Meaning |
|---|---:|---|
| Red | 10 | One mapped investigation |
| Orange | 20 | Two mapped investigations |
| Yellow | 30 | Three mapped investigations |
| Green | 40+ | Four or more mapped investigations |

4. Under **Command and Control**, locate **T1071.001 – Web Protocols**. Hover over the cell to verify its score of **40** and read the case notes. Right-click it for evidence links.
5. Locate **T1105 – Ingress Tool Transfer** and **T1059.001 – PowerShell** (under Execution). Each now has a score of **30** in the current combined layer (unchanged since SOC337). Select the desired technique and use **Technique Controls → Score** (bar-chart icon) to inspect the numerical score without changing it.

![Figure 02: Combined proactive threat hunts](../screenshots/02_combined_proactive_hunts_matrix.png)

**Figure 02:** Matrix preview of all 10 hunts. Web Protocols has the highest score, appearing in four hunts.

### Step 6 – Save and document the results

1. Click the **Save Layer** button and choose the single-layer JSON download to retain a copy.
2. Capture the combined matrix with its legend visible. For a full-size image, select **Render Layer to SVG** and download the rendered image.
3. Save the latest screenshot as `combined_threat_hunts_and_soc_range.png` (or `combined_proactive_threat_hunts.png` for the original baseline).

Review the evidence before declaring an incident. For example, the Storm-3429 search found no exact matches for 26 published IP indicators in 17,023 reviewed records.

![Figure 03: Storm-3429 indicator comparison](../evidence/15_storm-3429_16_graph_ioc_results.png)

**Figure 03:** The reviewed indicator search did not confirm suspicious activity.

[View all 20 supporting screenshots](../guides/detailed-correlation.md#5-evidence-screenshots)

**Troubleshooting:** If no colors appear, confirm you uploaded the combined JSON instead of creating a blank layer. If a technique is hidden, expand the annotated sub-techniques.

## Defender incident correlation (Cases 2–5)

[Separate Defender case correlation](../defender-cases-2-5/README.md) compares four lab incidents without changing the original 10-hunt matrix. The review identifies three ATT&CK reference techniques and zero confirmed adversary executions; Cases 4 and 5 remain unmapped.

```bash
python3 correlate_hunts.py --defender-cases
```

**Overview:** Generates a separate [Navigator review layer](../defender-cases-2-5/Combined_Defender_Review.generated.json) using sanitized case summaries. Scores measure case-reference frequency, not confirmed attacks.

## SOC Range incident correlation (SOC337, SOC343 and SOC220)

[Separate SOC Range case review](../soc-range/README.md) documents six mappings each from SOC337 and SOC343, and four from SOC220. Use the [individual SOC337 layer](../soc-range/layers/soc337.json), [individual SOC343 layer](../soc-range/layers/soc343.json) or [individual SOC220 layer](../soc-range/layers/soc220.json) for case-specific evidence, or generate a separate combined comparison with the ten proactive hunts:

```bash
python3 correlate_hunts.py --soc-cases
```

**Expected output:** 13 investigations, 40 unique techniques, highest overlap four investigations. With SOC220, Malicious File (T1204.002) and Startup Folder (T1547.001) increase from 20 to 30; Spearphishing Link (T1566.002) increases from 10 to 20; Data Encrypted for Impact (T1486) is newly assessed at 10. T1059.001 and T1105 remain at 30. [Download the combined Navigator JSON](../navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json).

The original ten-hunt layer and Defender case review remain unchanged. The new layer mixes proactive hunt references with three explicitly labelled simulated incidents; scores represent investigation mapping frequency, not confirmed adversary execution, severity or detection coverage.

**Validation:** Python generated the current 13-investigation, 40-technique combined layer and verified all four SOC220 contributions with all other technique entries unchanged. The baseline and Defender review outputs remained byte-identical. The analyst's current Navigator screenshot confirms T1204.002 at 30; previous screenshots remain historical.

### Verify the updated score in Navigator

1. Open the [13-investigation combined layer](../navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json).
2. Under **Command and Control**, left-click the yellow **T1105 – Ingress Tool Transfer** cell.
3. Select **Technique Controls** and click the **Score** (bar-chart icon).
4. Verify that the score field displays `30`. Do not modify the value.

![Figure 13: Score control and T1105 score of 30 highlighted in red](../screenshots/12_soc337_navigator_score_30_annotated.png)

**Figure 13 (earlier SOC337 example; score unchanged):** The red outlines identify the Score icon and the score field showing 30. This is an annotated visual illustration of the analyst's capture; the [unmodified original screenshot](../screenshots/12_soc337_navigator_score_30_original.png) is the evidence source. A score of 30 means that three investigations map this technique, not that three compromises or attacks were confirmed.


![Figure 14: T1204.002 Malicious File score of 20 highlighted in red](../screenshots/13_soc343_navigator_score_20_annotated.png)

**Figure 14 (historical SOC343 capture, current T1204.002 score is 30):** The red outline highlights the score field showing 20 for T1204.002. This is an annotated visual illustration; [view the unmodified original screenshot](../screenshots/13_soc343_navigator_score_20_original.png) as the primary evidence. Twenty points means two mapped investigations, not two confirmed attacks.

![Figure 15: Big Head Malicious File score of 30 outlined in red](../screenshots/14_soc220_navigator_score_30_annotated.png)

**Figure 15:** The highlighted score field confirms T1204.002 at 30 after SOC220. [Original, unmodified screenshot](../screenshots/14_soc220_navigator_score_30_original.png). Three mappings do not establish three confirmed compromises.

**Simple example:** T1204.002 – Malicious File previously appeared in one investigation (10 points). SOC343 added a second mapping (20); SOC220 adds a third (30). Select T1204.002 under Execution and verify 30 using the Score control. T1547.001 also increases to 30; T1105 remains at 30. Use the cell comments and report links to review the evidence.

## Automated correlation for future hunts

[Python correlation script](../correlate_hunts.py) automatically scores and combines completed hunt mappings into one Enterprise Navigator layer, without manually creating or merging tabs. No additional Python packages are required.

### Step 1 – Prepare a temporary test workspace in Kali Linux

If you already have the repository, you can navigate to the correlation folder in your existing checkout. For a safe disposable test using the smallest required checkout, run these commands individually:

1. Create a temporary workspace.

```bash
cd "$(mktemp -d)"
```

**Overview:** Creates and opens a temporary directory, leaving the existing portfolio untouched.

2. Download a lightweight repository copy.

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/jbanday808/apt-threat-hunting-public.git
```

**Overview:** Retrieves the recent repository history and downloads file contents on demand.

![Figure 04: Temporary workspace and clone](../screenshots/03_automation_temporary_workspace_and_clone.png)

**Figure 04:** Temporary workspace and initial repository download.

3. Open the repository.

```bash
cd apt-threat-hunting-public
```

**Overview:** Enters the downloaded repository folder.

![Figure 05: Opening the repository](../screenshots/04_automation_open_repository.png)

**Figure 05:** Entering the cloned repository.

4. Retrieve only the correlation project.

```bash
git sparse-checkout set threat-hunt/proactive-threat-hunt-correlation
```

**Overview:** Downloads the selected project files without retrieving the entire portfolio.

![Figure 06: Additional repository clone output](../screenshots/05_automation_additional_clone_output.png)

**Figure 06:** Additional repository download captured during setup. This screenshot shows a clone command, not the sparse-checkout command; the extra clone is not required.

5. Open the correlation folder.

```bash
cd threat-hunt/proactive-threat-hunt-correlation
```

**Overview:** Opens the Python script and individual hunt layers.

![Figure 07: Opening the correlation folder](../screenshots/06_automation_open_correlation_folder.png)

**Figure 07:** Correlation project folder ready for testing. Local terminal usernames are redacted in all four screenshots.

### Step 2 – Generate the current correlation

```bash
ls -l correlate_hunts.py
```

**Overview:** Confirms the Python script is available.

![Figure 08: Script availability](../screenshots/07_automation_verify_script.png)

**Figure 08:** The Python script exists in the test workspace.

```bash
python3 correlate_hunts.py
```

**Overview:** Reads the completed hunts in `layers/` and regenerates `navigator-layers/Combined_Threat_Hunts.generated.json`. The existing published snapshot remains unchanged.

**Expected baseline output:**

```text
10 hunts | 31 unique techniques
Highest overlap: 4 hunts
```

To include the SOC337, SOC343 and SOC220 incidents in a separate combined layer, update your existing checkout and run:

```bash
git pull --ff-only
python3 correlate_hunts.py --soc-cases
```

**Latest combined output:**

```text
13 investigations | 40 unique techniques
Highest overlap: 4 investigations
```

The new file is `navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json`. The original baseline output is preserved.

![Figure 09: Baseline execution](../screenshots/08_automation_baseline_test.png)

**Figure 09:** Live Kali test confirms 10 hunts, 31 unique techniques and a highest overlap of four hunts.

```bash
ls -lh navigator-layers/Combined_Threat_Hunts.generated.json
```

**Overview:** Confirms the combined Navigator layer was created.

![Figure 10: Generated Navigator file](../screenshots/09_automation_verify_generated_layer.png)

**Figure 10:** The historical test showed the generated layer (61 KB). Current versions save the file in `navigator-layers/`. Local username and file owner/group names are redacted.

### Step 3 – Add a completed hunt

After completing the next hunt, enter its unique case name and the technique IDs from your reviewed MITRE ATT&CK mapping. Replace the example values below with your own (use a public report URL only if appropriate).

```bash
python3 correlate_hunts.py --add "New Hunt" T1071.001 T1059.001
```

**Overview:** Saves the new individual layer, assigns 10 points per mapped technique and immediately rebuilds the combined correlation. Repeat this command with a different case name after each completed hunt. Optionally append `--reference "https://your-public-report-url"` to retain a link to the hunt report. Verify the technique IDs against Enterprise ATT&CK before running; the script checks their format, not membership in the ATT&CK catalog.

If an individual layer already exists, edit that layer in `layers/` and rerun Step 2 instead. The two training-only controls are excluded by filename. Keep combined layers outside the `layers/` folder.

#### Optional: Test the automation with an example hunt

Only in the temporary test workspace, run:

```bash
python3 correlate_hunts.py --add "Example Future Hunt" T1071.001 T1059.001
```

**Overview:** Adds one simulated hunt and automatically recalculates the correlation. This is a test, not an actual new threat hunt.

![Figure 11: Adding an example hunt](../screenshots/10_automation_add_example_hunt.png)

**Figure 11:** Live test confirms 11 hunts, 31 unique techniques and five hunts sharing the highest-scored technique. The published real-hunt dataset remains unchanged.

### Step 4 – View the updated matrix

1. Open [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
2. Select **Open Existing Layer → Upload from local**.
3. Open `navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json` for the latest 13-investigation comparison, or `navigator-layers/Combined_Threat_Hunts.generated.json` for the original proactive baseline. Sort by descending score.

**Overview:** Green indicates a technique mapped in four or more investigations. The score divided by ten is the number of mapped cases. Scores indicate overlap, not attack severity, detection coverage or confirmed compromise. For the current score of 30, see [Figure 13 and score instructions](#verify-the-updated-score-in-navigator).

#### Optional historical test: Verify the numerical score of 50 in Navigator

1. Under **Command and Control**, left-click **T1071.001 – Web Protocols**.
2. Select **Technique Controls**, then click the **Score** (bar-chart) icon.
3. Verify that the field displays `50` for the optional eleventh-hunt test. Do not change the value.

![Figure 12: Navigator score 50](../screenshots/11_automation_navigator_score_50.png)

**Figure 12:** Red highlight and arrow identify the score of 50, confirming five hunts mapped to Web Protocols in the test. The original 10-hunt correlation remains at 40.

Optional terminal verification (requires `jq`):

```bash
jq '.techniques[] | select(.score == 50) | {techniqueID, score}' navigator-layers/Combined_Threat_Hunts.generated.json
```

**Overview:** Displays only techniques scored 50 in the generated file; the test returned `T1071.001`.

**Validation:** Tested against the 10 existing threat hunts. All 31 technique scores match the published matrix. An example eleventh hunt increased a shared technique's score from 40 to 50. Duplicate technique IDs within a hunt are counted only once.

## Summary of Findings

The latest combined investigation maps 40 unique techniques across 13 investigations, while the original ten-hunt baseline contains 31 unique techniques.

| Shared technique | Combined score | Meaning |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Suspicious web communications considered in four hunts. |
| T1078.004 – Cloud Accounts | 30 | Unauthorized account access considered in three hunts. |
| T1098.001 – Additional Cloud Credentials | 30 | Unauthorized credentials considered in three hunts. |
| T1114.002 – Remote Email Collection | 30 | Unauthorized email access considered in three hunts. |
| T1059.001 – PowerShell | 30 | Script-related activity mapped in three investigations, including SOC337. |
| T1105 – Ingress Tool Transfer | 30 | File-transfer-related activity mapped in three investigations, including SOC337. |
| T1204.002 – Malicious File | 30 | User interaction mapped in three investigations, including SOC220. |
| T1547.001 – Registry Run Keys / Startup Folder | 30 | Startup-related activity mapped in three investigations, including SOC220. |
| T1566.002 – Spearphishing Link | 20 | Mapped in SOC337 and SOC220. |
| T1486 – Data Encrypted for Impact | 10 | Assessed SOC220 mapping; content encryption unverified. |

**Why it matters:** Shared techniques help analysts prioritize monitoring. Scores indicate common hunt topics, not attack severity or confirmed compromise.

## Supporting material

- [Automated correlation script](../correlate_hunts.py) · [Automation instructions](#automated-correlation-for-future-hunts).
- [Latest 13-investigation combined layer](../navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json) · [SOC337 individual layer](../soc-range/layers/soc337.json) · [SOC343 individual layer](../soc-range/layers/soc343.json) · [SOC220 individual layer](../soc-range/layers/soc220.json) · [SOC Range case review](../soc-range/README.md).
- [Original ten-hunt combined layer](../navigator-layers/Combined_All_Threat_Hunts.json) · [All 10 individual proactive layers in one file](../navigator-layers/All_10_Individual_Layers.json) · [Separate layer files](../layers/).
- [Manual ten-layer correlation walkthrough](../guides/manual-correlation.md) — create and combine individual layers from scratch.
- [20 evidence screenshots](../guides/detailed-correlation.md#5-evidence-screenshots).
- [CSV correlation matrix](../data/correlation-matrix.csv) · [Evidence manifest](../data/evidence-manifest.csv).
- [All 12 portfolio cases, including two training-only exercises](../navigator-layers/Combined_Portfolio_Including_Controls.json).

## References

- [HTB Academy – Introduction to Detection Engineering](https://academy.hackthebox.com/course/preview/introduction-to-detection-engineering) (ATT&CK Navigator training)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [Navigator usage guide](https://github.com/mitre-attack/attack-navigator/blob/main/USAGE.md)
- [Navigator layer file format v4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)

[Threat Hunt index](../../README.md) · [Detection Engineering](../../../detection-engineering/README.md) · [Repository home](../../../README.md)
