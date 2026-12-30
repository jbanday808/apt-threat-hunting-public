# Defender Cases 2–5 | MITRE ATT&CK Correlation

**Author:** James Banday  
**Review date:** December 30, 2026 (HST)  
**Scope:** Four authorized Windows lab cases; no confirmed adversary technique execution.

## Overview

MITRE ATT&CK describes common attacker behaviors. Correlation compares case evidence for similar patterns and helps analysts decide what to investigate next.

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

Run from the existing `proactive-threat-hunt-correlation` folder:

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

1. Download [Combined_Defender_Review.generated.json](Combined_Defender_Review.generated.json).
2. Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
3. Select **Open Existing Layer → Upload from local** and choose the JSON file.
4. Select a colored technique to review its evidence notes and source links.

**Validation:** Python test reproduced the original 10-hunt baseline (31 unique techniques, highest overlap 4), verified all three review scores and rejected conflicting command modes. The original hunt dataset remains unchanged.

## Related proactive hunts

The existing 10-hunt layer also references T1059.001 (two hunts) and T1204.002 (one hunt). T1486 is absent from that layer. Shared labels indicate investigation topics, not a common attacker or linked incident. Keep the two matrices separate.

**Why it matters:** Comparing evidence-supported findings and review leads helps prioritize investigation while preventing false conclusions and inflated coverage claims.

[Back to proactive threat hunt correlation](../README.md)
