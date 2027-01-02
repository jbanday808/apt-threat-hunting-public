# SOC Range Incident Correlation | MITRE ATT&CK Navigator

[Correlation project](../README.md) · [SOC337 incident report](../../../incident-response/soc337-lazarus-phishing/incident-report.md) · [SOC343 incident report](../../../incident-response/soc343-winrar-zero-day/incident-report.md) · [SOC220 incident report](../../../incident-response/soc220-big-head-ransomware/incident-report.md)

**Author:** James Banday  
**Updated:** January 1, 2027 (HST)\
**Scope:** Authorized simulated incident response. The original ten proactive hunts and the separate Defender Cases 2–5 review are unchanged.

## Summary

The SOC337 case was investigated using Email Security, Exchange, Windows Security logs, Sysmon, PowerShell and VirusTotal. Email delivery, malicious link access, download-process activity, archive extraction and malicious archive presence were verified. The phishing email was deleted and the workstation isolated. Six ATT&CK techniques are mapped, with evidence statuses retained rather than treating every mapping as confirmed adversary execution.

### Investigation terms and tools

**What is a phishing email?** A deceptive message designed to trick someone into clicking a link, opening an attachment or sharing sensitive information.  
**Example:** SOC337 used a fake Coinbase job invitation to lure the recipient to a malicious website.

**What are Windows Security logs?** Records of security-related activities on a Windows computer.  
**Example:** An analyst can review recorded sign-in attempts or process creation, when the relevant auditing is enabled.

**What is Sysmon?** A Windows monitoring tool that records detailed system activity for security investigations.  
**Example:** Sysmon recorded suspicious process creation and file creation during the reviewed cases.

**What is PowerShell?** A Windows command-line and scripting tool used to manage computers and examine information.  
**Example:** The analyst used PowerShell to calculate a suspicious file's SHA-256 hash.

**What is VirusTotal?** A service that compares a file or website's reputation against multiple security vendors.  
**Example:** VirusTotal reported 17/68 malicious detections for SOC337's archive. The result supported the investigation but did not prove execution.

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

### SOC343 investigation terms

**What is WinRAR?** Software used to compress and extract files from archives.  
**Example:** In SOC343, a vulnerable WinRAR version extracted a malicious résumé-themed archive.

**What is a DLL?** A Dynamic Link Library is a file containing shared code that Windows programs can use.  
**Example:** SOC343 identified a suspicious DLL named `msedge.dll`; successful loading was not independently confirmed.

**What is C2?** Command and Control is a communication channel an attacker may use to remotely control compromised systems.  
**Example:** A defender might look for suspicious connections to a known malicious server. SOC343 did not independently confirm such communication.

**What is HTB Log Management?** A training platform tool for searching recorded system and network security events.  
**Example:** The analyst used it to corroborate suspicious WinRAR file creation and a registry modification.

## SOC220 technique mapping – Big Head ransomware

SOC220 was investigated using Email Security, Endpoint Security, Log Management, Sysmon, PowerShell, VirusTotal and Microsoft Defender. Email delivery, executable launch and malicious Startup artifacts were corroborated; the analyst reported 100% final simulator success. Full scan completion, content encryption and exfiltration remain unverified.

| Technique | Status | Supporting evidence |
|---|---|---|
| [T1566.002 – Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) | Observed | Deceptive membership-offer email and subsequent download evidence. |
| [T1204.002 – Malicious File](https://attack.mitre.org/techniques/T1204/002/) | Observed | Sysmon recorded execution via Windows Explorer; sample hash matched alert. |
| [T1547.001 – Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | Observed | Malicious Startup executables created and executed; persistence across reboot unverified. |
| [T1486 – Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) | Assessed | Ransom note and renamed filenames support assessment; actual file-content encryption not independently verified. |

[Read the incident report](../../../incident-response/soc220-big-head-ransomware/incident-report.md). The individual layer retains three observed and one assessed mapping; the score measures mapping frequency, not threat severity.

## Ready-to-use Navigator layers

**What is MITRE ATT&CK Navigator?** A visual matrix that helps security teams organize and compare known attacker behaviors.  
**Example:** T1204.002 (Malicious File) has a score of 30 because three reviewed investigations map to that technique. The score does not mean three compromises were confirmed.

- [SOC337 individual layer](layers/soc337.json) — six techniques.
- [SOC343 individual layer](layers/soc343.json) — six techniques.
- [SOC220 individual layer](layers/soc220.json) — four techniques (three observed, one assessed).
- [Combined proactive hunts + SOC Range](../navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json) — 13 mapped investigations, 40 unique techniques.

| Shared technique | Original proactive score | After SOC337 + SOC343 | With SOC220 |
|---|---:|---:|---:|
| T1059.001 – PowerShell | 20 | 30 | 30 |
| T1105 – Ingress Tool Transfer | 20 | 30 | 30 |
| T1566.002 – Spearphishing Link | Not mapped | 10 | 20 |
| T1204.001, T1140, T1036 | Not mapped | 10 each | 10 each |
| T1204.002 – Malicious File | 10 | 20 | 30 |
| T1547.001 – Registry Run Keys / Startup Folder | 10 | 20 | 30 |
| T1486 – Data Encrypted for Impact | Not mapped | Not mapped | 10 (assessed) |
| T1566.001, T1059.003, T1112, T1546.015 | Not mapped | 10 each | 10 each |

Scores represent **mapping frequency**: each reviewed investigation contributes ten points per technique. A score of 30 means three cases map the technique; it does not measure severity, detection coverage or confirmed execution. The highest overlap remains four investigations.

## Python automation

**What is Python automation?** Using a Python script to perform repetitive tasks automatically instead of doing them manually.  
**Example:** In this project, Python combines the 13 investigations, counts 40 unique techniques and calculates their scores for MITRE ATT&CK Navigator.

**What is JSON?** JavaScript Object Notation is a text format that stores structured information so different programs can read it.  
**Example:** A Navigator JSON file stores technique IDs, scores and evidence comments. In this project, Python generates the combined file and Navigator displays its scores as colored cells.

**What is Kali Linux?** A Linux operating system that includes tools for cybersecurity analysis, digital forensics and authorized security testing.  
**Example:** In this project, the analyst used Kali Linux to run the Python correlation script and view the results in MITRE ATT&CK Navigator.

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

**What it does:** Downloads the latest portfolio updates, including SOC220, without automatically creating a merge commit.

### Step 3 – Generate the combined SOC Range Navigator layer

```bash
python3 correlate_hunts.py --soc-cases
```

**What it does:** Combines the ten proactive hunts with SOC337, SOC343 and SOC220, calculates mapping-frequency scores and saves the updated Navigator JSON. The original baseline and separate Defender review are unchanged.

**Verified Python output (January 1, 2027, clean checkout):**

```text
13 investigations | 40 unique techniques
Highest overlap: 4 investigations
```

The optional mode reads the original proactive layers and the separately stored SOC Range case layers. It validates unique names, identifiers, version compatibility, technique scores and the presence of SOC case evidence comments and references. It writes a separate combined Navigator JSON file without modifying the original baseline layer or Defender review. The script operates on local JSON only; it does not contact targets or execute samples.

### View the matrix

Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose **Open Existing Layer → Upload from local**, and select the combined JSON file. Use cell comments and links to inspect the evidence behind each mapping. The standalone SOC337, SOC343 and SOC220 layers can also be imported individually.

**Validation (Python):** Regenerated the combined layer, verified all four SOC220 score changes and unchanged entries elsewhere, and reproduced the ten-hunt baseline and Defender review byte-for-byte. The [original SOC343 Navigator screenshot](../screenshots/13_soc343_navigator_score_20_original.png) historically records T1204.002 at 20 before SOC220; the latest generated layer shows 30. The analyst's [SOC220 Navigator screenshot](../screenshots/14_soc220_navigator_score_30_original.png) confirms T1204.002 at 30; [annotated copy](../screenshots/14_soc220_navigator_score_30_annotated.png).

## Troubleshooting errors and fixes

[**SOC Range correlation troubleshooting**](troubleshooting.md) — Python script location, updating the Kali checkout, regenerating the combined layer and verifying the score.
