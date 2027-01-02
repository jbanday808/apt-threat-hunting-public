# SOC220 – MITRE ATT&CK Mapping

[Incident report](incident-report.md) · [Response and mitigation](incident-response-and-mitigation.md)

**Analyst:** James Banday  
**Investigation:** HTB SOC Range, January 1, 2027 (HST)

**What is MITRE ATT&CK mapping?** Matching observed security evidence to standardized descriptions of attacker behavior.

**Example:** A malicious executable launched by a user is consistent with [User Execution: Malicious File (T1204.002)](https://attack.mitre.org/techniques/T1204/002/).

| Technique | Evidence / assessment |
|---|---|
| T1566.002 – Spearphishing Link | Confirmed email containing a deceptive download link; correlated origin metadata. |
| T1204.002 – Malicious File | Confirmed execution through Windows Explorer. |
| T1547.001 – Registry Run Keys / Startup Folder | Confirmed Startup file placement and execution; persistence across reboot unverified. |
| T1486 – Data Encrypted for Impact | Candidate mapping supported by ransom note and filename changes; file contents were not independently verified. |

[SOC220 ATT&CK Navigator layer](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/proactive-threat-hunt-correlation/soc-range/layers/soc220.json) · [Combined defensive correlation and automation](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/proactive-threat-hunt-correlation/README.md) — three observed mappings and one assessed mapping. Scores measure mapped investigations, not confirmed impact.
