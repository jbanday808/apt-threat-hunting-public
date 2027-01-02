# SOC337 – Lazarus Phishing | MITRE ATT&CK Mapping

[Incident report](incident-report.md) · [Response and mitigation](incident-response-and-mitigation.md)

**Analyst:** James Banday  
**Investigation:** HTB SOC Range, December 31, 2026 (HST)

**What is MITRE ATT&CK mapping?** It matches observed or suspected behavior to a common set of names and technique IDs, allowing security teams to compare investigations.

**Example:** A malicious link delivered by email maps to [T1566.002 – Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/).

[View the SOC337 Navigator correlation and evidence status](../../threat-hunt/proactive-threat-hunt-correlation/soc-range/README.md).

| Technique | Evidence / assessment |
|---|---|
| T1566.002 – Spearphishing Link | Delivered recruitment-themed message with a malicious link. |
| T1204.001 – Malicious Link | Browser history recorded user interaction. |
| T1059.001 – PowerShell | Native process-creation telemetry recorded archive extraction. |
| T1105 – Ingress Tool Transfer | Download activity and recovered malicious ZIP support payload staging. |
| T1140 – Deobfuscate/Decode Files or Information | Archive extraction and recovered contents. |
| T1036 – Masquerading | Suspected deceptive driver-update theme in the extracted scripts. |

Mapping documents observed behavior and assessed technique relationships; it does not establish that a named actor executed the activity.
