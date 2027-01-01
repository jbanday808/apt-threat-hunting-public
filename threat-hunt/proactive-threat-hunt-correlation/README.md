# Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Original baseline:** December 27, 2026 (HST)  
**Updated:** January 1, 2027 (HST)  
**Outcome:** 13 investigations, 40 unique techniques; highest overlap of four investigations.

## Overview

**What is threat hunt correlation?** Comparing security investigations to identify common attacker behaviors and prioritize what defenders should monitor. MITRE ATT&CK Navigator displays these behaviors in a color-coded map, while Python automates the scoring and comparison.

The latest view combines ten proactive threat hunts and three SOC Range incidents: [SOC337 – Phishing](../../incident-response/soc337-lazarus-phishing/incident-report.md), [SOC343 – WinRAR zero-day](../../incident-response/soc343-winrar-zero-day/incident-report.md), and [SOC220 – Big Head ransomware](../../incident-response/soc220-big-head-ransomware/incident-report.md).

**Tools:** Python, Kali Linux, MITRE ATT&CK Navigator and GitHub.

## Correlation results

| Dataset | Investigations | Unique techniques | Navigator layer |
|---|---:|---:|---|
| Original proactive hunts | 10 | 31 | [Baseline JSON](navigator-layers/Combined_All_Threat_Hunts.json) |
| Combined threat hunts and SOC Range | 13 | 40 | [Combined JSON](navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json) |
| Separate Defender case review | 4 | 3 review references | [Defender review](defender-cases-2-5/README.md) |

### Key findings

| MITRE ATT&CK technique | Score | What it means |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Suspicious web communication considered in four investigations |
| T1059.001 – PowerShell | 30 | Suspicious script activity |
| T1105 – Ingress Tool Transfer | 30 | Suspicious file transfers |
| T1078.004 – Cloud Accounts | 30 | Possible unauthorized cloud account access |
| T1098.001 – Additional Cloud Credentials | 30 | Unexpected credentials added to cloud accounts |
| T1114.002 – Remote Email Collection | 30 | Possible unauthorized email collection |
| T1204.002 – Malicious File | 30 | Suspicious file activity |
| T1547.001 – Registry Run Keys / Startup Folder | 30 | Suspicious automatic startup activity |
| T1566.002 – Spearphishing Link | 20 | Deceptive links used to deliver threats |
| T1486 – Data Encrypted for Impact | 10 | Possible ransomware encryption; not independently verified |

Each mapped investigation adds 10 points. Red = 10, orange = 20, yellow = 30, green = 40 or more. Scores show how frequently a behavior was mapped, not attack severity, detection coverage or confirmed compromise.

### Big Head ransomware contribution

| Technique | Previous score | Updated score |
|---|---:|---:|
| Malicious File (T1204.002) | 20 | 30 |
| Startup Folder (T1547.001) | 20 | 30 |
| Spearphishing Link (T1566.002) | 10 | 20 |
| Data Encrypted for Impact (T1486) | Not mapped | 10 |

Three mappings were based on observed evidence; the encryption mapping is assessed because actual file-content encryption was not independently verified.

## How to generate and view the combined layer

**Step 1 – Run Python from your updated Kali checkout:**

```bash
cd ~/apt-threat-hunting-public/threat-hunt/proactive-threat-hunt-correlation
git pull --ff-only
python3 correlate_hunts.py --soc-cases
```

**Verified Python output:**

```text
13 investigations | 40 unique techniques
Highest overlap: 4 investigations
```

**Step 2 – Open the map:** Visit [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), select **Open Existing Layer → Upload from local**, and upload [Combined_Threat_Hunts_and_SOC_Range.generated.json](navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json).

**Step 3 – Verify the score:** Select the Malicious File cell (T1204.002), open **Technique Controls → Score**, and confirm the current value is 30. Do not change the scores.

![Historical SOC343 Navigator score of 20](screenshots/13_soc343_navigator_score_20_annotated.png)

**Example:** The historical SOC343 screenshot shows a score of 20 (two investigations). Big Head adds a third mapping, raising the current score to 30. [View the original screenshot](screenshots/13_soc343_navigator_score_20_original.png).

## Supporting material

- [Complete step-by-step guide and screenshots](guides/complete-step-by-step.md)
- [SOC Range case mappings](soc-range/README.md) · [Big Head individual layer](soc-range/layers/soc220.json)
- [Python correlation script](correlate_hunts.py)
- [Detailed correlation evidence](guides/detailed-correlation.md) · [Manual correlation guide](guides/manual-correlation.md)
- [Original baseline data](data/) · [Separate Defender review](defender-cases-2-5/README.md)

**Validation:** Python verified all four Big Head score changes and 40 unique techniques across 13 investigations. The original ten-hunt baseline and separate Defender review remained unchanged. Navigator visual verification of the updated score is pending.

[Threat Hunt index](../README.md) · [Repository home](../../README.md)
