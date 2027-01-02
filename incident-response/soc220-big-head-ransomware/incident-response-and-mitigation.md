# SOC220 – Incident Response and Recommended Mitigation

[Incident report](incident-report.md) · [Investigation commands](investigation-commands.md) · [Evidence screenshots](screenshots/README.md)

**Analyst:** James Banday  
**Date:** January 1, 2027 (HST)  
**Environment:** HTB SOC Range training investigation

**What is the 7-Step Incident Response process?** A structured approach to preparing for, identifying, analyzing, containing, removing, recovering from and learning from a security incident.

| Step / Phase | Action / status |
|---|---|
| Step 1 – Preparation | Reviewed the alert, authorized scope, evidence sources and timestamp requirements. |
| Step 2 – Identification | Validated family via alert hash, ransom notes and corroborating filename evidence. |
| Step 3 – Analysis | Correlated email, Sysmon and Log Management records; established initial access and one confirmed infected device. |
| Step 4 – Containment | **Required:** Endpoint isolation and email containment were recommended; successful EDR isolation status not independently documented. |
| Step 5 – Eradication | **Verified at targeted location:** Startup folder empty following remediation. Four evidence files staged and hashed; off-host transfer unverified. |
| Step 6 – Recovery | **Pending:** Defender full scan initiated, final outcome not available. Require approved integrity validation and recovery before reconnecting. |
| Step 7 – Lessons learned | Improve email screening, approved application control, Startup monitoring, cross-source correlation and log retention. |

Additional mitigation: Search authorized endpoint records for verified file hashes; use validated email and download indicators for scope analysis. Preserve original evidence, investigate new findings and use an approved clean image if host integrity cannot be established.
