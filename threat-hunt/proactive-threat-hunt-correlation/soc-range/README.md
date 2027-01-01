# SOC Range Incident Correlation | MITRE ATT&CK Navigator

[Correlation project](../README.md) · [SOC337 incident report](../../../incident-response/soc337-lazarus-phishing/incident-report.md) · [SOC343 incident report](../../../incident-response/soc343-winrar-zero-day/incident-report.md)

**Author:** James Banday  
**Investigation date:** December 31, 2026 (HST)  
**Scope:** Authorized simulated incident response. The original ten proactive hunts and the separate Defender Cases 2–5 review are unchanged.

## Summary

The SOC337 case was investigated using Email Security, Exchange, Windows Security logs, Sysmon, PowerShell and VirusTotal. Email delivery, malicious link access, download-process activity, archive extraction and malicious archive presence were verified. The phishing email was deleted and the workstation isolated. Six ATT&CK techniques are mapped, with evidence statuses retained rather than treating every mapping as confirmed adversary execution.

## SOC337 technique mapping

| Technique | Status | Supporting evidence |
|---|---|---|
| [T1566.002 – Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) | Observed | Delivered phishing message containing a malicious invitation URL. |
| [T1204.001 – Malicious Link](https://attack.mitre.org/techniques/T1204/001/) | Observed | Browser history recorded link access. |
| [T1059.001 – PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Observed | Sysmon Event 1 recorded archive-extraction process activity. |
| [T1105 – Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | Supported | Download-process records and malicious archive presence corroborate staging; two download attempts targeted the same path. |
| [T1140 – Deobfuscate/Decode Files or Information](https://attack.mitre.org/techniques/T1140/) | Supported | Archive extraction and five recovered files. No further obfuscation or execution established. |
| [T1036 – Masquerading](https://attack.mitre.org/techniques/T1036/) | Assessed | NVIDIA-themed files and scripts suggest a deceptive software-update pretext. |

**Observed** means the described activity was recorded in lab telemetry. **Supported** means multiple artifacts support the mapping but limitations remain. **Assessed** means a defensive hypothesis based on the recovered artifacts. These labels do not prove a named actor, a production compromise, or that downstream scripts or drivers executed.

## SOC343 technique mapping

SOC343 was validated using Sysmon, Windows PowerShell, HTB Log Management and VirusTotal. WinRAR opened the malicious archive; suspicious file creation and registry modification were corroborated, and targeted eradication and containment were verified. The reopened simulator reported 100% success, score 40. DLL loading and C2 communication were not independently confirmed.

| Technique | Status | Supporting evidence |
|---|---|---|
| [T1566.001 – Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) | Supported | Phishing is the accepted simulator initial-access answer; original email delivery independently unverified. |
| [T1204.002 – Malicious File](https://attack.mitre.org/techniques/T1204/002/) | Observed | WinRAR opened the malicious archive; User Execution was the accepted playbook answer. |
| [T1059.003 – Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/) | Observed | Sysmon Event ID 1 recorded suspicious shell activity. |
| [T1547.001 – Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | Observed | Event ID 11 recorded creation of a malicious Startup shortcut. |
| [T1112 – Modify Registry](https://attack.mitre.org/techniques/T1112/) | Observed | Event ID 13 recorded successful suspicious registry-value modification. |
| [T1546.015 – Component Object Model Hijacking](https://attack.mitre.org/techniques/T1546/015/) | Assessed | Registry evidence supports suspected COM-based persistence; successful DLL loading not confirmed. |

## Ready-to-use Navigator layers

- [SOC337 individual layer](layers/soc337.json) — six techniques.
- [SOC343 individual layer](layers/soc343.json) — six techniques.
- [Combined proactive hunts + SOC Range](../navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json) — 12 mapped investigations, 39 unique techniques.

| Shared technique | Original proactive score | With SOC337 | With SOC337 + SOC343 |
|---|---:|---:|---:|
| T1059.001 – PowerShell | 20 | 30 | 30 |
| T1105 – Ingress Tool Transfer | 20 | 30 | 30 |
| T1566.002, T1204.001, T1140, T1036 | Not mapped | 10 each | 10 each |
| T1204.002 – Malicious File | 10 | 10 | 20 |
| T1547.001 – Registry Run Keys / Startup Folder | 10 | 10 | 20 |
| T1566.001, T1059.003, T1112, T1546.015 | Not mapped | Not mapped | 10 each |

Scores represent **mapping frequency**: each reviewed investigation contributes ten points per technique. A score of 30 means three cases map the technique; it does not measure severity, detection coverage or confirmed execution. The highest overlap remains four investigations.

## Python automation

Run each command individually in Kali Linux:

### Step 1 – Open the correlation project directory

```bash
cd ~/apt-threat-hunting-public/threat-hunt/proactive-threat-hunt-correlation
```

**What it does:** Changes to the folder containing the correlation script and Navigator layers.

### Step 2 – Pull the latest repository updates

```bash
git pull --ff-only
```

**What it does:** Downloads the latest portfolio updates, including SOC343, without automatically creating a merge commit.

### Step 3 – Generate the combined SOC Range Navigator layer

```bash
python3 correlate_hunts.py --soc-cases
```

**What it does:** Combines the ten proactive hunts with SOC337 and SOC343, calculates mapping-frequency scores and saves the updated Navigator JSON. The original baseline and separate Defender review are unchanged.

**Verified Kali output (December 31, 2026 HST):**

```text
12 investigations | 39 unique techniques
Highest overlap: 4 investigations
```

The optional mode reads the original proactive layers and the separately stored SOC Range case layers. It validates unique names, identifiers, version compatibility, technique scores and the presence of SOC case evidence comments and references. It writes a separate combined Navigator JSON file without modifying the original baseline layer or Defender review. The script operates on local JSON only; it does not contact targets or execute samples.

### View the matrix

Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose **Open Existing Layer → Upload from local**, and select the combined JSON file. Use cell comments and links to inspect the evidence behind each mapping. The standalone SOC337 and SOC343 layers can also be imported individually.

**Validation (Python):** Reproduced the ten-hunt baseline scores and exact Defender review JSON, generated 12 investigations and 39 techniques, verified all six SOC343 contributions and unchanged scores elsewhere, and rejected conflicting command modes. The analyst's live Kali run confirmed the updated counts; the [original Navigator screenshot](../screenshots/13_soc343_navigator_score_20_original.png) independently records T1204.002 at 20. [Annotated illustration](../screenshots/13_soc343_navigator_score_20_annotated.png).
