# Defender Cases 2–5 | MITRE ATT&CK Correlation

**Author:** James Banday  
**Review date:** December 30, 2026 (HST)  
**Scope:** Four authorized Windows lab cases; no confirmed adversary technique execution.

## Overview

### What is MITRE ATT&CK?

[MITRE ATT&CK](https://attack.mitre.org/) is a cybersecurity reference that organizes common attacker behaviors. A **tactic** describes the goal of an attack, and a **technique** describes a method used to pursue that goal.

**Example:** Ransomware can make files inaccessible by encrypting data. MITRE identifies this behavior as [T1486 – Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/). Cases 2 and 3 contained ransomware-related detections, making T1486 a shared review lead; no encryption was confirmed.

**Correlation:** Compares case evidence for similar patterns and helps analysts decide what to investigate next.

## Incident review

| Case | Severity / priority | Recorded findings | ATT&CK review status |
|---|---|---|---|
| [2 – WannaCry](../../../incident-response/wannacry/incident-report.md) (126) | Medium / 61 | One alert resolved; matching file detected; four evidence entries remained Active. | One training analogy and one review lead. |
| [3 – Multiple threat families](../../../incident-response/defender-lab-alert-triage/incident-report.md) (129) | High / 89 | 40 alerts; 69 prevention records; one verified quarantine. Closure reported. | Two review leads; execution unverified. |
| [4 – Attack disruption](../../../incident-response/defender-attack-disruption/incident-report.md) (146) | High / 59 | Two alerts resolved; automatic isolation completed. | Unmapped; trigger not established. |
| [5 – Suspicious activity](../../../incident-response/defender-suspicious-endpoint-activity/incident-report.md) (147) | High / 48 | Two alerts resolved; closed as Benign Positive – Security Testing. | Unmapped; trigger not established. |

## ATT&CK correlation matrix

| Technique | Tactic | Case 2 | Case 3 | Case 4 | Case 5 | Review score |
|---|---|---|---|---|---|---:|
| [T1486 – Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) | Impact | Review lead | Review lead | — | — | 20 |
| [T1204.002 – Malicious File](https://attack.mitre.org/techniques/T1204/002/) | Execution | Training analogy | — | — | — | 10 |
| [T1059.001 – PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Execution | — | Review lead | — | — | 10 |

- **Review lead:** A detection label suggests a behavior worth reviewing. Ransomware detections in Cases 2 and 3 do not prove encryption; the PowerSploit alert title in Case 3 does not prove PowerShell execution.
- **Training analogy:** Case 2's reported unsuccessful file launch resembles T1204.002, but no successful execution was confirmed.
- **Unmapped:** Cases 4 and 5 do not provide technique-level evidence. Automatic isolation is a defensive action, not an attacker technique.

**Example:** T1486 receives 20 points because two cases reference ransomware. The score is case-reference frequency, not Microsoft incident priority, attack severity, confirmed encryption or detection coverage. A filename containing an ATT&CK ID is not proof of execution.

## Python automation

### Step 1 – Download the repository to Kali Linux

Run each command individually.

```bash
cd ~
```

**Overview:** Opens the home directory to start the setup.

```bash
find ~ /tmp -name correlate_hunts.py 2>/dev/null
```

**Overview:** Searches for an existing copy of the Python script. If no results appear, download the repository.

```bash
git clone --depth 1 --filter=blob:none --sparse https://github.com/jbanday808/apt-threat-hunting-public.git
```

**Overview:** Downloads a lightweight repository copy into the home directory. If a checkout already exists, use the existing local repository instead of cloning again.

```bash
cd ~/apt-threat-hunting-public
```

**Overview:** Opens the downloaded GitHub repository.

```bash
git sparse-checkout set threat-hunt/proactive-threat-hunt-correlation
```

**Overview:** Retrieves only the correlation project and required files.

```bash
cd threat-hunt/proactive-threat-hunt-correlation
```

**Overview:** Opens the folder containing the Python script.

**Troubleshooting:** `python3: can't open file` means the script is missing from the current directory. `cd: no such file or directory` means the folder is missing or the command was run from the wrong directory. Follow the setup commands in order.

### Step 2 – Run the automation

From the correlation project folder:

```bash
python3 correlate_hunts.py --defender-cases
```

**Overview:** Reads [reviewed case mappings](case-mappings.json), counts each technique once per case, and generates a separate Navigator layer from local JSON. No network queries, sample execution or security-control changes are performed.

Expected output:

```text
4 cases | 3 review techniques | 0 confirmed executions
Highest review overlap: 2 cases
Unmapped cases: 4, 5
```

### Step 3 – Open and verify the Navigator layer

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```

**Overview:** Opens MITRE ATT&CK Navigator in the default browser.

1. Select **Open Existing Layer → Upload from local**.
2. Open `~/apt-threat-hunting-public/threat-hunt/proactive-threat-hunt-correlation/defender-cases-2-5/Combined_Defender_Review.generated.json` (or [download the ready-made layer](Combined_Defender_Review.generated.json)).
3. Under **Impact**, select the orange **T1486 – Data Encrypted for Impact** cell.
4. Open **Technique Controls → Score** (bar-chart icon) and verify the value **20**.

![Figure 01: T1486 review score 20 highlighted in red](screenshots/01_navigator_score_20.png)

**Figure 01:** The red outline identifies the score field. T1486 references two cases (10 points each); no encryption or adversary execution was confirmed. [Original screenshot](screenshots/01_navigator_score_20_original.png).

**Validation:** The Kali run on December 30, 2026 reproduced four reviewed cases, three review techniques and zero confirmed executions. Python testing also reproduced the original 10-hunt baseline (31 unique techniques, highest overlap 4), verified all three review scores and rejected conflicting command modes. The original hunt dataset remains unchanged.

## Related proactive hunts

The existing 10-hunt layer also references T1059.001 (two hunts) and T1204.002 (one hunt). T1486 is absent from that layer. Shared labels indicate investigation topics, not a common attacker or linked incident. Keep the two matrices separate.

**Why it matters:** Comparing evidence-supported findings and review leads helps prioritize investigation while preventing false conclusions and inflated coverage claims.

[Back to proactive threat hunt correlation](../README.md)
