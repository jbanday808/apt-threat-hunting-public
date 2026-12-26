# Seven-step incident response: WannaCry

[Incident report](incident-report.md) · [Walkthrough](../../malware/wannacry/README.md)

**What is incident response?** Incident response is a step-by-step process used to investigate and control a security threat. For example, an analyst verifies a malware alert, removes the confirmed threat and checks the system before returning it to service.

**Lab outcome:** Microsoft Defender confirmed the WannaCry-associated file. The analyst reported manual removal, verified full antivirus scan completion and closed the case as **Benign Positive**. No successful ransomware execution or production compromise was confirmed. **CAT 3 – Unsuccessful Activity Attempt** is a simulated lab label only.

| Step | What the analyst did | Tools used / next action |
|---|---|---|
| 1. Preparation | Prepared an authorized, isolated analysis lab and organized evidence. | Kali Linux, Windows VM, SHA-256, analysis tools. |
| 2. Detection and reporting | Reviewed one medium-severity Defender alert for Ransom:Win32/WannaCrypt!pz; confirmed the exact SHA-256 matched the analyzed sample. | Defender XDR, VirusTotal, SHA-256. |
| 3. Triage and analysis | Identified a 64-bit DLL named .exe, examined static evidence and reviewed Windows records. The reported direct launch failed; no successful execution was established. | Ghidra, Sysmon, Noriben, PowerShell, YARA. |
| 4. Containment | Used the isolated lab environment. No production endpoint isolation was required or performed. | VM network isolation; keep malware evidence offline. |
| 5. Eradication and remediation | Analyst reported manually deleting the file. Verification found no known copy at the checked locations and no active Defender threats in the scoped query. | PowerShell, Defender Action Center. Automatic quarantine was not verified. |
| 6. Recovery and validation | Verified a full scan completed from 8:57:36 to 9:30:34 PM HST; 16/16 preserved evidence files passed integrity checks. Four training-image files were recovered intact. | Defender Antivirus, SHA-256, Autopsy, The Sleuth Kit. Use a verified clean pre-malware snapshot or fresh VM for future work. |
| 7. Lessons learned | Recorded findings, logging limitations and corrective actions; closed the Defender case as Benign Positive with one resolved alert and zero active alerts. | Incident report, YARA validation and documented response procedures. |

**Why it matters:** A malware detection confirms a suspicious file was identified, not necessarily that the malware executed. The response documents the evidence, removal checks and case closure without claiming complete VM cleanliness.

[Defender detection, remediation and case closure (Figures 48–56)](../../dynamic-analysis/wannacry/README.md#follow-up--defender-xdr-detection-and-case-closure)

## Root cause investigation

See the [Incident Report: Root Cause Analysis](incident-report.md#root-cause-analysis-rca) for the verified file-transfer history, unsuccessful launch and impact assessment. The case-specific root cause is documented there once to avoid duplication.

## Mitigations and validation

**What are mitigations?** Mitigations are protective measures that reduce the risk or impact of a security incident. For example, applying Windows updates and maintaining tested backups can reduce ransomware risk.

| Recommended measure | How to verify |
|---|---|
| Apply applicable Windows security updates, including MS17-010 where relevant, and retire obsolete SMBv1 where feasible. | Review approved patch and configuration records. |
| Keep Defender and endpoint protection enabled. | Confirm protection status and use harmless, approved tests. |
| Improve Sysmon file-creation and image-load logging. | Verify expected events are collected, retained and searchable. |
| Validate YARA rules and SPL searches before production use. | Test authorized positive and negative controls and review false positives. |
| Restrict unnecessary network access and maintain tested offline or immutable backups. | Review firewall policy and perform authorized recovery exercises. |
| Preserve incident evidence and follow approved reporting procedures. | Maintain verified evidence hashes, case notes and response records. |

**Scope:** The lab response above was performed or documented in the authorized training environment. Recommended production mitigations are not claims of completed production changes.

[Microsoft historical WannaCry analysis](https://www.microsoft.com/en-us/security/blog/2017/05/12/wannacrypt-ransomware-worm-targets-out-of-date-systems/) · [CISA ransomware guidance](https://www.cisa.gov/stopransomware)
