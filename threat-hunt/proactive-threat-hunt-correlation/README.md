# Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Original baseline:** December 27, 2026 HST  
**Updated:** January 1, 2027 HST\
**Outcome:** 13 investigations, 40 unique techniques; highest overlap of four investigations.

## Overview

**What is threat hunt correlation?** Comparing security investigations to identify shared behaviors and prioritize monitoring. MITRE ATT&CK Navigator displays those behaviors in a color-coded matrix. For example, a technique mapped in three investigations receives a score of 30.

The latest view combines ten proactive threat hunts, the [SOC337 simulated phishing incident](../../incident-response/soc337-lazarus-phishing/incident-report.md), the [SOC343 WinRAR zero-day incident](../../incident-response/soc343-winrar-zero-day/incident-report.md), and the [SOC220 Big Head ransomware incident](../../incident-response/soc220-big-head-ransomware/incident-report.md). The original ten-hunt baseline and separate Defender case review remain unchanged. A mapped technique is not proof of a production compromise.

**Tools:** Python, Kali Linux, MITRE ATT&CK Navigator, GitHub.

## Correlation results

| Dataset | Investigations | Unique techniques | Navigator layer |
|---|---:|---:|---|
| Original proactive hunts | 10 | 31 | [Baseline JSON](navigator-layers/Combined_All_Threat_Hunts.json) |
| Proactive hunts + SOC337 + SOC343 + SOC220 | 13 | 40 | [Updated combined JSON](navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json) |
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
| T1204.002 – Malicious File | 30 | SOC220 adds a third investigation |
| T1547.001 – Registry Run Keys / Startup Folder | 30 | SOC220 adds a third investigation |
| T1566.002 – Spearphishing Link | 20 | SOC220 adds a second investigation |
| T1486 – Data Encrypted for Impact | 10 | Newly assessed SOC220 mapping; file-content encryption unverified |
| T1566.001, T1059.003, T1112, T1546.015 | 10 each | Four newly mapped techniques from SOC343 |

Red = 10; orange = 20; yellow = 30; green = 40 or more. Scores measure mapping frequency, not attack severity, confirmed compromise or coverage.

## How to generate and view the updated layer

**Step 1 – Update an existing Kali checkout and run the script:**

```bash
cd ~/apt-threat-hunting-public/threat-hunt/proactive-threat-hunt-correlation
git pull --ff-only
python3 correlate_hunts.py --soc-cases
```

**Verified Python output (Jan 1, 2027, clean checkout):**

```text
13 investigations | 40 unique techniques
Highest overlap: 4 investigations
```

**Step 2 – Upload the layer:** Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), select **Open Existing Layer → Upload from local**, and open `navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json`.

**Step 3 – Verify SOC220's contribution:** Under **Execution**, select **T1204.002 – Malicious File**. Click **Technique Controls → Score** (bar-chart icon) and verify `30`. T1547.001 also has a score of `30`; T1566.002 is `20`, and T1486 is `10` (assessed only). Do not change the scores.

![Figure 14: T1204.002 Malicious File score of 20 highlighted in red](screenshots/13_soc343_navigator_score_20_annotated.png)

**Figure 14 (historical SOC343 capture, before SOC220; current score is 30):** The red outline highlights the score field showing 20 for T1204.002. This is an annotated visual illustration; [view the unmodified original screenshot](screenshots/13_soc343_navigator_score_20_original.png) as the primary evidence. Twenty points means two mapped investigations, not two confirmed attacks.

![Figure 13: T1105 score field and Score tool outlined in red](screenshots/12_soc337_navigator_score_30_annotated.png)

**Figure 13 (previous SOC337 walkthrough; the score remains unchanged):** Red outlines illustrate where to find the Score control and value of 30. [View the unmodified original evidence screenshot](screenshots/12_soc337_navigator_score_30_original.png). The annotated image is an illustration of that capture.

**Example:** T1204.002 mapped to one prior investigation (10 points); SOC343 added a second mapping (20), and SOC220 added a third (30). T1105 remains at 30 from the earlier SOC337 update. Read the cell comments for evidence context before reaching any conclusion.

## Detailed guides and supporting material

- **[Complete, detailed step-by-step investigation and automation walkthrough](guides/complete-step-by-step.md)** — full setup, screenshots, original baseline, manual scoring, automation testing, score verification and troubleshooting.
- [SOC Range case correlation and individual layers](soc-range/README.md) · [SOC343 JSON](soc-range/layers/soc343.json) · [SOC220 JSON](soc-range/layers/soc220.json)
- [Automated Python correlation script](correlate_hunts.py)
- [Evidence and detailed correlation guide](guides/detailed-correlation.md)
- [Manual ten-layer walkthrough](guides/manual-correlation.md)
- [Original baseline CSV and evidence manifest](data/)
- [Incident Response index](../../incident-response/README.md)

**Validation:** On January 1, 2027, the existing Python script generated 13 investigations, 40 unique techniques and maximum overlap four. All four SOC220 contributions were verified; all other technique entries and the original baseline and Defender review outputs remained unchanged. The earlier analyst Kali run and historical SOC343 screenshot document the 12-investigation comparison; current Navigator GUI confirmation is pending.

## References

- [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
- [Navigator layer format v4.5](https://github.com/mitre-attack/attack-navigator/blob/master/layers/spec/v4.5/layerformat.md)
- [HTB Academy – Introduction to Detection Engineering](https://academy.hackthebox.com/course/preview/introduction-to-detection-engineering)

[Threat Hunt index](../README.md) · [Repository home](../../README.md)
