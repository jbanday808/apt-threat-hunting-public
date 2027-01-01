# Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Date:** December 27, 2026 (HST)  
**Outcome:** 31 techniques mapped across 10 proactive threat hunts.

This investigation compares previous threat hunts to identify common attacker behaviors and help prioritize security monitoring. It does not establish a confirmed compromise.

## Overview

### What is proactive threat hunt correlation?

Comparing investigations to identify shared patterns. For example, several hunts may examine suspicious web communications.

### What is MITRE ATT&CK Navigator?

An interactive, color-coded map of known attacker behaviors. For example, if four threat hunts examine suspicious web communications, Navigator can highlight that shared behavior to help analysts decide what to monitor.

### Analysis objective

Combine all 10 threat hunts into one matrix and identify shared techniques.

## Project folders

| Folder | Purpose |
|---|---|
| [Navigator layers](navigator-layers/) | Downloadable combined and batch JSON files. |
| [Individual layers](layers/) | Original case mappings used by Python. |
| [Guides](guides/) | Detailed evidence and manual correlation walkthroughs. |
| [Data](data/) | Correlation matrix and evidence manifest. |
| [Screenshots](screenshots/) | Matrix previews and practice screenshots. |
| [Defender Cases 2–5](defender-cases-2-5/) | Separate incident review and Navigator layer. |
| [SOC Range incidents](soc-range/README.md) | Reviewed SOC337 mappings and optional combined 11-investigation layer. |

## Tools and software used

| Tool | Purpose |
|---|---|
| Kali Linux or web browser | Access the Navigator. |
| MITRE ATT&CK Navigator | Visualize shared techniques. |
| GitHub | Store the ready-to-use layer and evidence. |

## Step-by-step investigation

### Step 1 – Identify the threat hunts

The combined layer includes four named actor or cluster hunts: [APT29](../APT29/README.md), [O-UNC-103](../o-unc-103/README.md), [Storm-3429](../storm-3429/README.md) and [Patchwork](../patchwork/README.md), plus six campaign or malware cases: [ClearFake](../clearfake-amatera/README.md), [MacFinger](../macfinger-down-the-drain/README.md), [RandApp](../randapp/README.md), [HashWhisker](../hashwhisker/README.md), [RKPRootkit](../rkprootkit/README.md) and [njRAT](../njrat/README.md).

### Step 2 – Download the ready-made layer

1. Open [Combined_All_Threat_Hunts.json](navigator-layers/Combined_All_Threat_Hunts.json).
2. Click GitHub's **Download raw file** button (download icon).
3. Save the `.json` file in your Downloads folder.

**Overview:** The file contains the 31 mapped techniques, scores and evidence links for all 10 hunts.

### Step 3 – Open MITRE ATT&CK Enterprise Navigator

Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) in any web browser, or run this command from Kali:

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```

**Overview:** Opens the interactive ATT&CK matrix. No account or software installation is required.

### Step 4 – Create the combined correlation

1. Select **Open Existing Layer**. If another layer is open, click **+** to open a new tab.
2. Click **Upload from local**.
3. Select `Combined_All_Threat_Hunts.json` from Downloads and click **Open**.
4. Confirm the tab is named **Combined proactive threat hunts — 10 threat cases** and the Enterprise matrix is displayed.

**Overview:** Loads all 10 hunts into a single layer with scores already calculated. No manual scoring or merging is required.

#### Easiest method: Create all 10 individual layers at once

1. Download [All_10_Individual_Layers.json](navigator-layers/All_10_Individual_Layers.json) using GitHub's **Download raw file** button.
2. Close any existing layers in Navigator, then select **Open Existing Layer → Upload from local**.
3. Open the downloaded file. All ten individual hunt tabs open with their technique scores already set to 10.

**Overview:** One import replaces creating and scoring ten separate layers manually. To view the final correlation, close the source tabs and upload [Combined_All_Threat_Hunts.json](navigator-layers/Combined_All_Threat_Hunts.json).

**Want to combine the layers yourself?** Import the [four actor layers](navigator-layers/APT_4_Individual_Layers.json) first and the [six campaign/malware layers](navigator-layers/Campaign_Malware_6_Individual_Layers.json) second. Combine each batch, save and close its tabs, then combine the two saved totals. This avoids Navigator's ten-active-layer limit. Follow the [manual ten-layer walkthrough](guides/manual-correlation.md#step-5--combine-the-first-four-layers).

#### Optional: Creating and scoring the first APT29 layer

1. Select **Create New Layer → Enterprise ATT&CK v20**. Name the layer **APT29** under Layer Controls.

![Figure 01A: Creating the first APT29 layer](screenshots/01_apt29_first_layer.png)

**Figure 01A:** APT29 layer created under Enterprise ATT&CK v20.

2. Select the mapped techniques, open **Technique Controls → Score** (bar-chart icon), enter `10` and press **Enter**.

![Figure 01B: Assigning a score of 10](screenshots/02_apt29_scored_techniques.png)

**Figure 01B:** The yellow outline and red arrow identify the Score field set to 10. The colored cells show the scored techniques. [Original screenshot](screenshots/02_apt29_scored_techniques_original.png).

**Note:** These screenshots demonstrate the controls using a broader APT29 profile. To reproduce the portfolio correlation, score only the eight case-specific APT29 technique IDs in the [manual guide](guides/manual-correlation.md#step-4--create-the-remaining-nine-layers).

### Step 5 – Read and verify the correlation

1. Under **Layer Controls**, use the sorting button to sort by descending score (highest first).
2. If necessary, expand annotated sub-techniques to reveal the colored cells.
3. Open the **legend** at the bottom-right of the matrix.

| Color | Score | Meaning |
|---|---:|---|
| Red | 10 | One hunt |
| Orange | 20 | Two hunts |
| Yellow | 30 | Three hunts |
| Green | 40 | Four hunts |

4. Under **Command and Control**, locate **T1071.001 – Web Protocols**. Hover over the cell to verify its score of **40** and read the case notes. Right-click it for evidence links.

![Figure 02: Combined proactive threat hunts](screenshots/02_combined_proactive_hunts_matrix.png)

**Figure 02:** Matrix preview of all 10 hunts. Web Protocols has the highest score, appearing in four hunts.

### Step 6 – Save and document the results

1. Click the **Save Layer** button and choose the single-layer JSON download to retain a copy.
2. Capture the combined matrix with its legend visible. For a full-size image, select **Render Layer to SVG** and download the rendered image.
3. Save your own screenshot as `combined_proactive_threat_hunts.png`.

Review the evidence before declaring an incident. For example, the Storm-3429 search found no exact matches for 26 published IP indicators in 17,023 reviewed records.

![Figure 03: Storm-3429 indicator comparison](evidence/15_storm-3429_16_graph_ioc_results.png)

**Figure 03:** The reviewed indicator search did not confirm suspicious activity.

[View all 20 supporting screenshots](guides/detailed-correlation.md#5-evidence-screenshots)

**Troubleshooting:** If no colors appear, confirm you uploaded the combined JSON instead of creating a blank layer. If a technique is hidden, expand the annotated sub-techniques.

## Defender incident correlation (Cases 2–5)

[Separate Defender case correlation](defender-cases-2-5/README.md) compares four lab incidents without changing the original 10-hunt matrix. The review identifies three ATT&CK reference techniques and zero confirmed adversary executions; Cases 4 and 5 remain unmapped.

```bash
python3 correlate_hunts.py --defender-cases
```

**Overview:** Generates a separate [Navigator review layer](defender-cases-2-5/Combined_Defender_Review.generated.json) using sanitized case summaries. Scores measure case-reference frequency, not confirmed attacks.

## SOC Range incident correlation (SOC337)

[Separate SOC Range case review](soc-range/README.md) documents six mappings from the completed SOC337 phishing investigation. Use the [individual SOC337 layer](soc-range/layers/soc337.json) for case-specific evidence, or generate a separate combined comparison with the ten proactive hunts:

```bash
python3 correlate_hunts.py --soc-cases
```

**Expected output:** 11 investigations, 35 unique techniques, highest overlap four investigations. PowerShell (T1059.001) and Ingress Tool Transfer (T1105) each increase from 20 to 30 points. [Download the combined Navigator JSON](navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json).

The original ten-hunt layer and Defender case review remain unchanged. The new layer mixes proactive hunt references with one explicitly labelled simulated incident; scores represent investigation mapping frequency, not confirmed adversary execution, severity or detection coverage.

**Validation:** Python tests reproduced the original ten-hunt scores and exact Defender review before generating the 11-investigation output, verified all six SOC337 contributions, and rejected conflicting command modes.

## Automated correlation for future hunts

[Python correlation script](correlate_hunts.py) automatically scores and combines completed hunt mappings into one Enterprise Navigator layer, without manually creating or merging tabs. No additional Python packages are required.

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

![Figure 04: Temporary workspace and clone](screenshots/03_automation_temporary_workspace_and_clone.png)

**Figure 04:** Temporary workspace and initial repository download.

3. Open the repository.

```bash
cd apt-threat-hunting-public
```

**Overview:** Enters the downloaded repository folder.

![Figure 05: Opening the repository](screenshots/04_automation_open_repository.png)

**Figure 05:** Entering the cloned repository.

4. Retrieve only the correlation project.

```bash
git sparse-checkout set threat-hunt/proactive-threat-hunt-correlation
```

**Overview:** Downloads the selected project files without retrieving the entire portfolio.

![Figure 06: Additional repository clone output](screenshots/05_automation_additional_clone_output.png)

**Figure 06:** Additional repository download captured during setup. This screenshot shows a clone command, not the sparse-checkout command; the extra clone is not required.

5. Open the correlation folder.

```bash
cd threat-hunt/proactive-threat-hunt-correlation
```

**Overview:** Opens the Python script and individual hunt layers.

![Figure 07: Opening the correlation folder](screenshots/06_automation_open_correlation_folder.png)

**Figure 07:** Correlation project folder ready for testing. Local terminal usernames are redacted in all four screenshots.

### Step 2 – Generate the current correlation

```bash
ls -l correlate_hunts.py
```

**Overview:** Confirms the Python script is available.

![Figure 08: Script availability](screenshots/07_automation_verify_script.png)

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

![Figure 09: Baseline execution](screenshots/08_automation_baseline_test.png)

**Figure 09:** Live Kali test confirms 10 hunts, 31 unique techniques and a highest overlap of four hunts.

```bash
ls -lh navigator-layers/Combined_Threat_Hunts.generated.json
```

**Overview:** Confirms the combined Navigator layer was created.

![Figure 10: Generated Navigator file](screenshots/09_automation_verify_generated_layer.png)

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

![Figure 11: Adding an example hunt](screenshots/10_automation_add_example_hunt.png)

**Figure 11:** Live test confirms 11 hunts, 31 unique techniques and five hunts sharing the highest-scored technique. The published real-hunt dataset remains unchanged.

### Step 4 – View the updated matrix

1. Open [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
2. Select **Open Existing Layer → Upload from local**.
3. Open `navigator-layers/Combined_Threat_Hunts.generated.json` and sort by descending score.

**Overview:** Green indicates a technique mapped in four or more hunts. The exact score divided by 10 is the number of hunts. Scores indicate overlap, not attack severity, detection coverage or confirmed compromise.

#### Verify the numerical score in Navigator

1. Under **Command and Control**, left-click **T1071.001 – Web Protocols**.
2. Select **Technique Controls**, then click the **Score** (bar-chart) icon.
3. Verify that the field displays `50` for the optional eleventh-hunt test. Do not change the value.

![Figure 12: Navigator score 50](screenshots/11_automation_navigator_score_50.png)

**Figure 12:** Red highlight and arrow identify the score of 50, confirming five hunts mapped to Web Protocols in the test. The original 10-hunt correlation remains at 40.

Optional terminal verification (requires `jq`):

```bash
jq '.techniques[] | select(.score == 50) | {techniqueID, score}' navigator-layers/Combined_Threat_Hunts.generated.json
```

**Overview:** Displays only techniques scored 50 in the generated file; the test returned `T1071.001`.

**Validation:** Tested against the 10 existing threat hunts. All 31 technique scores match the published matrix. An example eleventh hunt increased a shared technique's score from 40 to 50. Duplicate technique IDs within a hunt are counted only once.

## Summary of Findings

| Shared technique | Score | Meaning |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Suspicious web communications considered in four hunts. |
| T1078.004 – Cloud Accounts | 30 | Unauthorized account access considered in three hunts. |
| T1098.001 – Additional Cloud Credentials | 30 | Unauthorized credentials considered in three hunts. |
| T1114.002 – Remote Email Collection | 30 | Unauthorized email access considered in three hunts. |

**Why it matters:** Shared techniques help analysts prioritize monitoring. Scores indicate common hunt topics, not attack severity or confirmed compromise.

## Supporting material

- [Automated correlation script](correlate_hunts.py) · [Automation instructions](#automated-correlation-for-future-hunts).
- [Ready-to-use combined layer](navigator-layers/Combined_All_Threat_Hunts.json) · [All 10 individual layers in one file](navigator-layers/All_10_Individual_Layers.json) · [Separate layer files](layers/).
- [Manual ten-layer correlation walkthrough](guides/manual-correlation.md) — create and combine individual layers from scratch.
- [20 evidence screenshots](guides/detailed-correlation.md#5-evidence-screenshots).
- [CSV correlation matrix](data/correlation-matrix.csv) · [Evidence manifest](data/evidence-manifest.csv).
- [All 12 portfolio cases, including two training-only exercises](navigator-layers/Combined_Portfolio_Including_Controls.json).

## References

- [HTB Academy – Introduction to Detection Engineering](https://academy.hackthebox.com/course/preview/introduction-to-detection-engineering) (ATT&CK Navigator training)
- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [Navigator usage guide](https://github.com/mitre-attack/attack-navigator/blob/main/USAGE.md)
- [Navigator layer file format v4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)

[Threat Hunt index](../README.md) · [Detection Engineering](../../detection-engineering/README.md) · [Repository home](../../README.md)
