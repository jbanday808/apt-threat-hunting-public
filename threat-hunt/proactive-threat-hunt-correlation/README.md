# Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Original baseline:** December 27, 2026 HST  
**Updated:** December 31, 2026 HST  
**Outcome:** 11 investigations, 35 unique techniques; highest overlap of four investigations.

## Overview

**What is threat hunt correlation?** Comparing security investigations to identify shared behaviors and prioritize monitoring. MITRE ATT&CK Navigator displays those behaviors in a color-coded matrix. For example, a technique mapped in three investigations receives a score of 30.

The latest view combines ten proactive threat hunts and the [SOC337 simulated phishing incident](../../incident-response/soc337-lazarus-phishing/incident-report.md). The original ten-hunt baseline and separate Defender case review remain unchanged. A mapped technique is not proof of a production compromise.

**Tools:** Python, Kali Linux, MITRE ATT&CK Navigator, GitHub.

## Correlation results

| Dataset | Investigations | Unique techniques | Navigator layer |
|---|---:|---:|---|
| Original proactive hunts | 10 | 31 | [Baseline JSON](navigator-layers/Combined_All_Threat_Hunts.json) |
| Proactive hunts + SOC337 | 11 | 35 | [Updated combined JSON](navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json) |
| Defender case review | 4 | 3 review references | [Defender review](defender-cases-2-5/README.md) |

### Key findings

| Technique | Score | Meaning |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Mapped in four investigations |
| T1059.001 – PowerShell | 30 | Mapped in three investigations (previously two) |
| T1105 – Ingress Tool Transfer | 30 | Mapped in three investigations (previously two) |
| T1078.004 – Cloud Accounts | 30 | Mapped in three investigations |
| T1098.001 – Additional Cloud Credentials | 30 | Mapped in three investigations |
| T1114.002 – Remote Email Collection | 30 | Mapped in three investigations |

Red = 10; orange = 20; yellow = 30; green = 40 or more. Scores measure mapping frequency, not attack severity, confirmed compromise or coverage.

## How to generate and view the updated layer

**Step 1 – Update an existing Kali checkout and run the script:**

```bash
cd ~/apt-threat-hunting-public/threat-hunt/proactive-threat-hunt-correlation
git pull --ff-only
python3 correlate_hunts.py --soc-cases
```

**Expected and verified Kali output:**

```text
11 investigations | 35 unique techniques
Highest overlap: 4 investigations
```

**Step 2 – Upload the layer:** Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), select **Open Existing Layer → Upload from local**, and open `navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json`.

**Step 3 – Verify the score:** Under **Command and Control**, select **T1105 – Ingress Tool Transfer**. Click **Technique Controls → Score** (bar-chart icon) and verify `30`. Do not change the score.

![Figure 13: T1105 score field and Score tool outlined in red](screenshots/12_soc337_navigator_score_30_annotated.png)

**Figure 13:** Red outlines illustrate where to find the Score control and value of 30. [View the unmodified original evidence screenshot](screenshots/12_soc337_navigator_score_30_original.png). The annotated image is an illustration of that capture.

**Example:** T1105 mapped to two previous hunts (20 points); SOC337 added a third mapping (10 points). Its combined score is 30. Read the cell comments for evidence context before reaching any conclusion.

## Detailed guides and supporting material

- **[Complete, detailed step-by-step investigation and automation walkthrough](guides/complete-step-by-step.md)** — full setup, screenshots, original baseline, manual scoring, automation testing, score verification and troubleshooting.
- [SOC337 case correlation and individual layer](soc-range/README.md)
- [Automated Python correlation script](correlate_hunts.py)
- [Evidence and detailed correlation guide](guides/detailed-correlation.md)
- [Manual ten-layer walkthrough](guides/manual-correlation.md)
- [Original baseline CSV and evidence manifest](data/)
- [Incident Response index](../../incident-response/README.md)

**Validation:** The baseline and Defender review reproduced without changes. Python tests and the analyst's live Kali run confirmed the updated comparison; the original Navigator screenshot displays T1105 at 30.

## References

- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [Navigator layer format v4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)
- [HTB Academy – Introduction to Detection Engineering](https://academy.hackthebox.com/course/preview/introduction-to-detection-engineering)

[Threat Hunt index](../README.md) · [Repository home](../../README.md)
