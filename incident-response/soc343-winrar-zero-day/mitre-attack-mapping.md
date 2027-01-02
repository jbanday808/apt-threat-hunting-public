# SOC343 – WinRAR Zero-Day | MITRE ATT&CK Mapping

[Incident report](incident-report.md) · [Response and mitigation](incident-response-and-mitigation.md)

**Analyst:** James Banday  
**Investigation:** HTB SOC Range, December 31, 2026 (HST)

[View the SOC343 Navigator correlation and evidence status](../../threat-hunt/proactive-threat-hunt-correlation/soc-range/README.md#soc343-technique-mapping) · [Individual case layer](../../threat-hunt/proactive-threat-hunt-correlation/soc-range/layers/soc343.json).

**What is MITRE ATT&CK mapping?** Matching security evidence to standardized descriptions of attacker behavior.

**Example:** Opening a malicious archive is [User Execution: Malicious File (T1204.002)](https://attack.mitre.org/techniques/T1204/002/), which helps security teams recognize user-driven malware delivery.

| Technique | Evidence / assessment |
|---|---|
| T1566.001 – Spearphishing Attachment | Simulator-confirmed initial access; original email independently unverified. |
| T1204.002 – Malicious File | User opened the archive; accepted HTB execution answer. |
| T1059.003 – Windows Command Shell | Suspicious command execution recorded by Sysmon. |
| T1547.001 – Registry Run Keys / Startup Folder | Malicious shortcut created in the Startup folder. |
| T1112 – Modify Registry | Successful suspicious registry value modification confirmed. |
| T1546.015 – Component Object Model Hijacking | Registry evidence supports suspected COM-based persistence; DLL loading unconfirmed. |

CVE-2025-8088 is the vulnerability involved; exploitation is consistent with the evidence, but **User Execution** was the accepted playbook execution technique.
