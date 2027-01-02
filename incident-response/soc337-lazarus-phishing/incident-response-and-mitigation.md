# SOC337 – Lazarus Phishing | Incident Response and Recommended Mitigation

[Incident report](incident-report.md) · [Investigation commands](investigation-commands.md) · [MITRE ATT&CK mapping](mitre-attack-mapping.md)

**Analyst:** James Banday  
**Investigation:** HTB SOC Range, December 31, 2026 (HST)

**What is the 7-step incident response process?** A practical sequence for preparing, identifying, analyzing, containing, removing, recovering from and learning from a security incident; organizations may group these activities differently.

**Example:** Here, the analyst identified and investigated a phishing email, isolated the affected computer, and recommended cleanup and recovery after validating the evidence.

| Step / Phase | Action / status |
|---|---|
| Step 1 – Preparation | Reviewed the alert, established the authorized lab scope and identified relevant evidence sources. |
| Step 2 – Identification | Validated the alert and correlated email, network and endpoint evidence. |
| Step 3 – Analysis | Verified file metadata, hashes, reputation, process creation and extracted-file inventory. |
| Step 4 – Containment | **Completed:** Email deletion and endpoint isolation verified. |
| Step 5 – Eradication | **Recommended:** Preserve evidence, quarantine malicious artifacts, inspect unauthorized services/drivers and check for persistence. |
| Step 6 – Recovery | **Recommended:** Assess credential exposure, validate endpoint integrity and obtain approval before releasing containment. |
| Step 7 – Lessons Learned | Reputation supplements native telemetry and file verification; phishing links can lead to malicious downloads without attachments. |

Additional defensive controls:

- Block confirmed malicious domains, URLs and hashes through approved email, DNS, web and endpoint controls.
- Hunt for similar messages, matching hashes and correlated unusual browser/curl/PowerShell activity in authorized telemetry.
- Review authentication logs for suspicious access; rotate exposed credentials if justified.
- Strengthen phishing-resistant MFA, application controls, email filtering and endpoint monitoring.
