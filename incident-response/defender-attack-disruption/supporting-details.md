[Back to concise incident report](incident-report.md)

# ID 4: Compromised device (attack disruption)

[Incident Response](../README.md) · [Case 3](../defender-lab-alert-triage/incident-report.md) · [Case 5](../defender-suspicious-endpoint-activity/incident-report.md)

**Author:** James Banday | **Environment:** Authorized cybersecurity training lab | **Tool:** Microsoft Defender XDR

**Microsoft Defender reference:** [Case ID 4](https://security.microsoft.com/casesv2/incident/4) | Incident ID 146. Authorized portal access is required.

## Incident Response Summary

**Category:** Suspicious Activity (Microsoft Defender), High severity. The endpoint belonged to an authorized training lab; the exact detection trigger and formal incident classification remain unverified.

**Summary:** On **December 29, 2026 HST**, Microsoft Defender automatically isolated one Windows training endpoint through Attack Disruption. Case 4 (Incident 146) contained **two High severity alerts** and was automatically closed, with the resolution note recorded at **5:05:18 PM HST** and zero active alerts. Classification remains Not Set; the exact trigger and complete recovery remain unverified.

**What is an incident report?** A written record of a security investigation, including findings, evidence, response actions and next steps. Training reports must not be presented as confirmed production incidents.

**How to read the results:** Findings describe observed evidence; limitations identify what could not be verified. A detection does not prove successful execution, and closure does not prove complete recovery.

## The 5 Ws

- **Who:** The Cyber Threat Hunter reviewed Defender records; no attacker was identified.
- **What:** Confirmed the completed automatic isolation and reviewed both resolved EDR alerts.
- **When:** December 29, 4:23:50–4:27:51 PM HST; automatic resolution note recorded at 5:05:18 PM HST.
- **Where:** One Windows training endpoint and its Microsoft Defender case records.
- **Why:** Verify containment and distinguish automatic closure from a confirmed investigation outcome.

## Key findings

| Evidence | Recorded finding |
|---|---|
| Case ID | 4 |
| Incident ID | 146 |
| Incident category | SuspiciousActivity (Suspicious Activity) |
| Severity | High |
| Priority score | Initial 26; last recorded 59 (Medium priority) |
| Alerts | Two High severity EDR alerts, both resolved; 0/2 active |
| Alert titles | Potential human-operated malicious activity; Compromised device (attack disruption) |
| Evidence records and MITRE ATT&CK tactics | None listed in the exported report |
| Status | Closed |
| Classification | Not Set (Unknown in report) |
| Determination | Unknown |
| Containment | Device isolation completed by automatic attack disruption |
| Closure | Automatically resolved; closing note recorded 5:05:18 PM HST |

**Category vs. classification:** The category describes suspicious behavior reported by Defender. The classification records the investigation outcome. The menu contains Not Set, True Positive, Benign Positive and False Positive; SuspiciousActivity is a separate category, not a classification choice.

## What is Attack Disruption?

Attack Disruption is a built-in Microsoft Defender XDR security feature that automatically takes protective action when available security signals indicate an active cyberattack with high confidence. The feature helps limit potential damage while security analysts investigate.

**Example:** If Defender detects behavior consistent with ransomware spreading from a workstation, it can automatically isolate the workstation from most network communication while maintaining required security-management connectivity. Isolation helps protect other computers from potential harm.

### How it works

1. **Detect:** Defender correlates related security warnings to identify a possible attack.
2. **Contain:** Defender can automatically isolate an affected computer or restrict a suspected compromised account.
3. **Investigate:** A security analyst reviews the alerts, available evidence and completed response actions.
4. **Recover:** An authorized security team verifies remediation and recovery before returning affected systems to normal operation.

**Case 4 example:** Defender completed automatic isolation of the lab endpoint on December 29, 2026. Subsequent connection problems were consistent with isolation. The case was automatically resolved after both alerts were resolved; the exact detection trigger was not conclusively established.

**Why It Matters:** Attack Disruption reduces the time between detection and containment and helps limit the possible spread of an attack. Automatic isolation does not prove compromise, and automatic case closure does not verify complete recovery.

**Reference:** [Microsoft Learn – Automatic attack disruption in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption).

## Timeline of events

All times use Hawaii Standard Time (HST, UTC−10).

| Date | Time | Recorded event | Evidence |
|---|---|---|---|
| Dec 29, 2026 | 4:23:50–4:27:51 PM | First and last activity in the incident action details. | Action details. |
| Dec 29, 2026 | 4:33:40 PM | Defender created Case 4. | Activity log. |
| Dec 29, 2026 | 4:33 PM | Automated endpoint isolation submitted and recorded as Completed. | Action Center. |
| Dec 29, 2026 | 4:33:43 PM | Initial priority score set to 26. | Activity log. |
| Dec 29, 2026 | 4:33:52 PM | Priority changed from 26 to 21; case renamed to Suspicious activity incident on one endpoint; Attack Disruption tag added. | Activity log (three entries). |
| Dec 29, 2026 | 4:33:53 PM | Priority score changed from 21 to 39. | Activity log. |
| Dec 29, 2026 | 4:33:57 PM | Priority score changed from 39 to 33. | Activity log. |
| Dec 29, 2026 | 4:34:05 PM | Priority score changed from 33 to 39. | Activity log. |
| Dec 29, 2026 | 4:34:09 PM | Priority score changed from 39 to 33. | Activity log. |
| Dec 29, 2026 | 4:34:25 PM | Case renamed to Compromised device (attack disruption). | Activity log. |
| Dec 29, 2026 | 4:34:28 PM | Priority score changed from 33 to 55. | Activity log. |
| Dec 29, 2026 | 4:39:27 PM | Priority score changed from 55 to 62. | Activity log. |
| Dec 29, 2026 | 4:39:30 PM | Priority score changed from 62 to 55. | Activity log. |
| Dec 29, 2026 | 4:39:39 PM | Priority score changed from 55 to 60. | Activity log. |
| Dec 29, 2026 | 4:39:50 PM | Priority score changed from 60 to 55. | Activity log. |
| Dec 29, 2026 | 5:04:09 PM | Priority score changed from 55 to 60. | Activity log. |
| Dec 29, 2026 | 5:05:18 PM | System updated case properties and recorded closing notes confirming automatic resolution after all alerts were resolved. | Activity log (two entries). |
| Dec 29, 2026 | 5:07:03 PM | Priority score changed from 60 to 55. | Activity log. |
| Dec 29, 2026 | 5:07:34 PM | Priority score changed from 55 to 59. | Activity log. |
| Dec 29, 2026 | By approximately 5:53 PM | Operator reported deleting the lab VM. | Operator report; exact deletion time unverified. |
| Dec 29, 2026 | 6:56:38 PM | Case assigned for review after automatic resolution. | Activity log. |
| Dec 29, 2026 | 7:01 PM | Ten-page report exported: Closed, two resolved High severity alerts, 0 active alerts; classification and determination Unknown. | Case report. |

**Timeline summary:** All 21 case-management activity records are accounted for. The automatic resolution note was recorded 31 minutes and 38 seconds after case creation; no separate status-change timestamp is shown. Elapsed time is not analyst work time.

**Priority score example:** Defender assigned an initial score of 26 and last recorded a score of 59, which is Medium priority (15–85). The two alerts remain High severity. Priority score helps order investigations; severity describes possible impact. Neither value proves compromise. [Microsoft priority scoring guidance](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases).

## Findings and response

- Confirmed device isolation in the Defender action record.
- Reviewed the ten-page export, all 21 case-management activities and the automatic resolution note. No file or other evidence records were listed in the case; absence of listed evidence does not independently prove harmless activity.
- Preserved the distinction between case status, incident category and investigation classification.
- Recorded operator-reported VM decommissioning. No live recovery validation remains available.
- The case does not establish an unauthorized attack, the precise detection trigger, or complete remediation. Keep historical evidence available for review.

**Why It Matters:** Automatic containment helps limit potential damage. Automatic closure describes the portal workflow, not proof of a benign detection or a recovered device.

[Microsoft Learn – Automatic attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption) · [Microsoft Learn – Manage incident cases](https://learn.microsoft.com/en-us/defender-xdr/manage-incident-cases)

**Evidence handling:** The original screenshots and PDF remain private. Endpoint, tenant, account and individual alert identifiers are excluded from the public report.
