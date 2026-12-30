[Back to concise incident report](incident-report.md)

# ID 5: Suspicious activity incident on one endpoint

[Incident Response](../README.md) · [Related Case 3 report](../defender-lab-alert-triage/incident-report.md) · [Repository home](../../README.md)

**Author:** James Banday | **Environment:** Authorized cybersecurity training | **Tool:** Microsoft Defender XDR

**Microsoft Defender reference:** Case ID 5 | Incident ID 147 ([Open Case 5 in Microsoft Defender](https://security.microsoft.com/casesv2/incident/5)). Authorized portal access is required.

## Incident Response Summary

**Category:** Suspicious Activity (Microsoft Defender), High severity. [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) describes the authorized training context, not proof of the exact alert trigger.

**Summary:** On **December 29, 2026 HST**, Microsoft Defender detected suspicious activity during authorized HTB Academy WinDbg lab preparation. Case 5 (Incident 147) was **Closed at 6:02:39 PM HST**, with two High severity alerts resolved and zero active alerts. The recorded disposition was Benign Positive – Security Testing. The operator reported VM decommissioning; the exact detection trigger and complete recovery remain unverified.

**What is an incident report?** A written record of a security investigation, including findings, evidence, response actions and next steps. Training reports must not be presented as confirmed production incidents.

**How to read the results:** Findings describe observed evidence; limitations identify what could not be verified. A detection does not prove successful execution, and closure does not prove complete recovery.

## The 5 Ws

- **Who:** The Cyber Threat Hunter reviewed the training case; no attacker was identified.
- **What:** Reviewed two EDR alerts, the case timeline and the documented classification.
- **When:** December 29, 4:44:46–4:50:50 PM HST; case closed at 6:02:39 PM HST.
- **Where:** One authorized Windows training endpoint and Defender case records.
- **Why:** Assess suspicious activity in the lab context and document closure and evidence limits.

## Key findings

| Evidence | Verified finding |
|---|---|
| Severity | High |
| Affected assets | One training endpoint listed |
| Alerts | Two high-severity EDR alerts marked Detected during review |
| Detection names | Potential human-operated malicious activity; Compromised device (attack disruption) |
| Activity window | December 29, 4:44:46–4:50:50 PM HST |
| Case creation | December 29, 5:28:01 PM HST |
| Linked incident | Incident 147, confirmed in exported report |
| Evidence entries and MITRE ATT&CK tactics | No evidence entries or tactics listed in the case report |
| Response context | Earlier isolation verified on the same endpoint under a separate incident, not a confirmed second action for Case 5 |
| Final case status | Closed; Benign Positive – Security Testing; 0 active alerts |
| Closure time | December 29, 6:02:39 PM HST |
| Classification and determination time | December 29, 6:15:51 PM HST |

## Microsoft Defender incident scoring and severity

### What is a priority score?

Microsoft Defender uses machine learning to assign an incident a score from 0 to 100. A higher score helps analysts decide which case needs attention first. The calculation considers the seriousness of alerts, importance of affected assets, threat intelligence, unusual activity and attack-disruption signals. Microsoft does not provide a fixed point-by-point formula in its public guidance.

| Priority | Score range | Simple explanation |
|---|---:|---|
| 🔴 Top | 86–100 | Review first. |
| 🟠 Medium | 15–85 | Investigate according to urgency and impact. |
| ⚪ Low | 0–14 | Review through normal triage procedures. |

**Source:** [Microsoft Learn – Prioritize incident cases](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases) and [Microsoft Learn – Incident priority scoring](https://learn.microsoft.com/en-us/defender-xdr/incident-queue).

### What is severity?

Severity describes the potential harm of a detected threat. Priority score helps determine the order of investigation. A high-severity alert can belong to a medium-priority incident.

| Severity | Plain-language explanation | Practical example |
|---|---|---|
| 🔴 **High** | Serious potential harm to a device or wider organization. | Defender detects activity consistent with ransomware. An analyst investigates immediately to assess possible damage. |
| 🟠 **Medium** | Suspicious behavior that may indicate a security incident. | An unexpected program changes important Windows settings. An analyst checks whether the change was authorized. |
| 🟡 **Low** | A security concern with a potentially limited impact. | Antivirus stops and remediates common malware on one computer. An analyst verifies the scope and response result. |
| ⚪ **Informational** | A security observation useful for awareness and investigation. | Antivirus blocks a malicious download before infection. An analyst checks the prevention record for context. |

**Source:** [Microsoft Learn – Defender for Endpoint alert severity](https://learn.microsoft.com/en-us/defender-endpoint/alerts-queue#severity). Examples illustrate potential classifications; actual severity depends on observed behavior and organizational risk.

### Example from Case 5

| Case detail | Recorded result |
|---|---|
| Initial priority score | 26 |
| Most recent score in exported activity log | 48 (Medium priority) |
| Case severity | High |
| Alert severity breakdown | 2 High, 0 Medium, 0 Low, 0 Informational |

**Overview:** Defender recorded a score of 26 at case creation, followed by changes to 21, 39, 52 and 48. The last recorded score was 48 at 5:31:01 PM HST on December 29. Both alerts carried High severity even though the case had a Medium priority score. The exact contribution of individual signals is not available in the exported report.

**Why it matters:** A Medium priority score does not make a High severity alert harmless. Review both values, affected assets, available evidence, response status and closure criteria before making a decision.

## What is Attack Disruption?

Attack Disruption is a built-in Microsoft Defender XDR security feature that automatically takes protective action when available security signals indicate an active cyberattack with high confidence. The feature helps limit potential damage while security analysts investigate.

**Example:** If Defender detects behavior consistent with ransomware spreading from a workstation, it can automatically isolate the workstation from most network communication while maintaining required security-management connectivity. Isolation helps protect other computers from potential harm.

### How it works

1. **Detect:** Defender correlates related security warnings to identify a possible attack.
2. **Contain:** Defender can automatically isolate an affected computer or restrict a suspected compromised account.
3. **Investigate:** A security analyst reviews the alerts, available evidence and completed response actions.
4. **Recover:** An authorized security team verifies remediation and recovery before returning affected systems to normal operation.

**[Case 4 example](../defender-attack-disruption/incident-report.md):** Defender completed automatic isolation of the lab endpoint on December 29, 2026. Subsequent connection problems were consistent with isolation. The case was automatically resolved after both alerts were resolved; the exact detection trigger was not conclusively established.

**Case 5 context:** The verified isolation belongs to Case 4. No additional isolation action was confirmed for Case 5.

**Why It Matters:** Attack Disruption reduces the time between detection and containment and helps limit the possible spread of an attack. Automatic isolation does not prove compromise, and automatic case closure does not verify complete recovery.

**Reference:** [Microsoft Learn – Automatic attack disruption in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption).

## Timeline of events

All times use Hawaii Standard Time (HST, UTC−10). Earlier endpoint isolation is included for context only; a separate isolation action for Case 5 was not confirmed.

| Date | Time (HST) | Event | Evidence |
|---|---|---|---|
| Dec 29, 2026 | 4:23:50–4:27:51 PM | Suspicious activity recorded in a separate EDR incident on the same endpoint. | Earlier incident action details. |
| Dec 29, 2026 | 4:33 PM | Defender attack disruption submitted and completed endpoint isolation. | Completed Action Center record for the earlier incident. |
| Dec 29, 2026 | 4:44:46 PM | First activity recorded for Case 5 during reported WinDbg lab preparation and connection troubleshooting. | Case activity window and operator report. |
| Dec 29, 2026 | 4:50:50 PM | Last activity recorded for Case 5. | Case activity window. |
| Dec 29, 2026 | 5:28:01 PM | Defender created Case 5 (Incident 147). | Case activity log. |
| Dec 29, 2026 | 5:28:03 PM | Initial priority score set to 26. | Case activity log. |
| Dec 29, 2026 | 5:28:11 PM | Priority score changed from 26 to 21. | Case activity log. |
| Dec 29, 2026 | 5:28:15 PM | Case renamed from Potential human-operated malicious activity to Suspicious activity incident on one endpoint. | Case activity log. |
| Dec 29, 2026 | 5:28:16 PM | Priority score changed from 21 to 39. | Case activity log. |
| Dec 29, 2026 | 5:30:59 PM | Priority score changed from 39 to 52. | Case activity log. |
| Dec 29, 2026 | 5:31:01 PM | Priority score changed from 52 to 48. | Case activity log. |
| Dec 29, 2026 | By approximately 5:53 PM | Operator reported deleting the lab VM. | Operator report; exact deletion time unverified. |
| Dec 29, 2026 | 6:01:22 PM | Case assigned for investigation. | Case activity log. |
| Dec 29, 2026 | 6:02:39 PM | Closing notes recorded; status changed from New to Closed. | Case activity log (two entries). |
| Dec 29, 2026 | 6:15:51 PM | Classification changed to Benign Positive; determination changed to Security Testing. | Case activity log (two entries). |
| Dec 29, 2026 | 6:43 PM | Nine-page report exported; both high-severity alerts resolved, zero active alerts, one affected endpoint. | Exported case report, pages 1–9. |

**Timeline summary:** Case 5 recorded approximately six minutes of suspicious activity after an earlier isolation action. Defender closed the case 34 minutes and 38 seconds after creation and recorded the classification 13 minutes and 12 seconds after closure. Elapsed time is not analyst work time. All 12 case-management activities are accounted for in the timeline. The precise detection trigger and complete recovery remain unverified.

## Incident response – Step by step

### Step 1 – Identification

Review the case title, alert severity, and first and last activity. The case contained two high-severity alerts on one endpoint.

### Step 2 – Analysis

Compare the alert time with the authorized training timeline. The operator reported WinDbg lab preparation and network troubleshooting during the detection period. A historical activity screenshot shows an outbound DNS request to the lab's local resolver. The record is consistent with the reported connectivity troubleshooting, but does not identify the initiating process or establish the trigger for the two EDR alerts. Successful malicious execution was not established. The final case report lists no evidence entries or mapped MITRE ATT&CK tactics; the absence of listed evidence does not prove the absence of malicious activity.

### Step 3 – Scope

Check the affected asset and related alerts. The endpoint's identity matched the lab environment. A shared endpoint and similar titles do not prove that the separate incidents have the same cause.

### Step 4 – Containment

The earlier December 29 device isolation under [Case 4 (Incident 146)](../defender-attack-disruption/incident-report.md) was confirmed completed in Defender Action Center. Case 4 was subsequently shown as automatically closed; its classification remains Not Set. Isolation restricted network communication while retaining required security-management connectivity. No second isolation action was confirmed for Case 5.

### Step 5 – Eradication and recovery

The operator reported deleting the lab VM. This removes the guest from use as reported, but prevents further live validation. Preserve historical evidence and use a fresh, isolated VM for future training.

### Step 6 – Closure

The final case screenshots and exported nine-page case report confirm Closed, Benign Positive – Security Testing, and zero active alerts. The report records closure at 6:02:39 PM and classification at 6:15:51 PM HST. Closing notes document earlier device isolation, reported VM decommissioning, retention of historical evidence and the unconfirmed detection trigger. The recorded disposition is distinct from an independently verified determination. Case closure does not independently establish eradication or recovery.

### Step 7 – Lessons learned

Preserve alert visibility and review related cases independently until a common trigger is verified. A detection is not proof of attack execution, and resolving a case is not equivalent to verifying the endpoint's clean state.

## Case details – Supporting screenshots

### Figure 01 – Case identification and closure notes

![Figure 01: Case 5 details](screenshots/01_case_details.png)

**Overview:** The case details show Case ID 5, Incident ID 147, the SuspiciousActivity category and saved closing notes. The notes document containment, reported VM decommissioning and the unconfirmed detection trigger.

### Figure 02 – Alternate case details capture

![Figure 02: Case 5 closing notes](screenshots/02_case_closing_notes.png)

**Overview:** A second capture corroborates the case details. Both screenshots represent the same case, not separate alerts or response actions.

## Why It Matters

This investigation demonstrates how to correlate an endpoint detection with authorized training activity, verify a containment action and document limitations. Separating confirmed evidence from operator-reported context helps analysts avoid premature conclusions and preserve an accurate incident history.

## References

- [Microsoft Defender XDR: Investigate alerts](https://learn.microsoft.com/en-us/defender-xdr/investigate-alerts)
- [Microsoft Defender XDR: Manage incident cases](https://learn.microsoft.com/defender-xdr/manage-incident-cases)
- [Microsoft Defender XDR: Automatic attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)

**Evidence handling:** This public summary omits private tenant, account, endpoint and network identifiers. No raw incident report or private logs are included.
