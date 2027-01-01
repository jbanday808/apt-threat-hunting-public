# Proactive Threat Hunt Correlation | MITRE ATT&CK Navigator

**Author:** James Banday  
**Updated:** January 1, 2027 (HST)

## Overview

Threat hunt correlation compares security investigations to find common attacker behaviors and help defenders prioritize monitoring. This project uses Python to automate the comparison and MITRE ATT&CK Navigator to display the results in a color-coded map.

## Results

| Dataset | Investigations | Mapped techniques |
|---|---:|---:|
| Original threat hunts | 10 | 31 |
| Combined threat hunts and SOC Range cases | 13 | 40 |

The combined view includes [SOC337 – Phishing](../../incident-response/soc337-lazarus-phishing/incident-report.md), [SOC343 – WinRAR](../../incident-response/soc343-winrar-zero-day/incident-report.md), and [SOC220 – Big Head ransomware](../../incident-response/soc220-big-head-ransomware/incident-report.md).

### Key findings

| Behavior | Score | What it means |
|---|---:|---|
| T1071.001 – Web Protocols | 40 | Most frequently mapped behavior |
| T1204.002 – Malicious File | 30 | Suspicious file activity |
| T1547.001 – Startup Folder | 30 | Suspicious automatic startup activity |
| T1566.002 – Spearphishing Link | 20 | Deceptive links used to deliver threats |
| T1486 – Data Encrypted for Impact | 10 | Possible ransomware encryption; not independently verified |

Each mapped investigation adds 10 points. Red = 10, orange = 20, yellow = 30, green = 40 or more. Scores show how often behaviors appear in the reviewed investigations, not attack severity or confirmed compromises.

## Run the automation

From an updated repository checkout in Kali Linux:

```bash
cd ~/apt-threat-hunting-public/threat-hunt/proactive-threat-hunt-correlation
python3 correlate_hunts.py --soc-cases
```

**Verified output:**

```text
13 investigations | 40 unique techniques
Highest overlap: 4 investigations
```

Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), select **Open Existing Layer → Upload from local**, and upload the [combined JSON layer](navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json).

## Supporting material

- [Step-by-step guide and screenshots](guides/complete-step-by-step.md)
- [SOC Range case mappings](soc-range/README.md) · [Big Head individual layer](soc-range/layers/soc220.json)
- [Python script](correlate_hunts.py)
- [Original baseline](navigator-layers/Combined_All_Threat_Hunts.json) · [Separate Defender review](defender-cases-2-5/README.md)

**Validation:** All four Big Head mapping changes were verified in Python; the original baseline and Defender review remained unchanged. Current Navigator visual verification is pending.

[Threat Hunt index](../README.md) · [Repository home](../../README.md)
