# ID 3: Multiple threat families detected including Ransomware on one endpoint

[Incident Response](../README.md) · [Detailed supporting report](supporting-details.md)

**Microsoft Defender:** [Case ID 3](https://security.microsoft.com/casesv2/incident/3) | Incident ID 129. Authorized portal access required.

**Author:** James Banday | Authorized cybersecurity training

## Incident Response Summary

**Category:** Exploit, Malware, Ransomware, Suspicious Activity and Unwanted Software; High severity. [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) (reported training context); [CAT 3 – Unsuccessful Activity Attempt (Event)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52) is illustrative only.

**Summary:** On **December 25, 2026 HST**, Defender detected suspicious training files. The Cyber Threat Hunter reviewed **40 alerts and 69 prevented file evidence entries**. Case 3 was reported closed on December 29; saved closing notes record Benign Positive – Security Testing.

**What is an incident report?** A written record of a security investigation and its findings.

**How to read the results:** Verified findings are separate from unconfirmed activity.

## The 5 Ws

- **Who:** Cyber Threat Hunter.
- **What:** Multiple antivirus detections and response review.
- **When:** Dec 25, 9:30:55–9:31:49 PM HST.
- **Where:** One Windows training endpoint.
- **Why:** Verify prevention and remediation.

## Key findings and response

- **40 alerts:** 1 High, 3 Medium, 12 Low, 24 Informational; last recorded priority score **89/100 (Top)**.
- **69/69 file evidence entries** marked Prevented; 68 malicious, 1 suspicious. One completed quarantine action verified.
- No additional impacted asset or successful ransomware execution established.
- Earlier full antivirus scan ended before the detection cluster; a clean post-detection scan and complete remediation remain unverified.

## Timeline of events

All times HST (UTC−10).

| Date and time | Event |
|---|---|
| Dec 25, 9:30:34 PM | Earlier scan completed before alert activity. |
| Dec 25, 9:30:55–9:31:49 PM | Alert cluster; one confirmed quarantine. |
| Dec 29, 4:24:26 PM | Case created; severity increased to High during correlation. |
| Dec 29, 5:15:40 PM | Priority score reached 89. |
| Dec 29, 5:28 PM | Export recorded 40 active alerts and 69 prevented evidence entries. |
| Dec 29, ~5:48 PM | Operator reported case closure. |
| Dec 29, by ~5:53 PM | Operator reported deleting lab VM. |

[Full timeline with all 12 case-management activity records](supporting-details.md#timeline-of-events).

## Microsoft Defender incident scoring and severity

Priority score measures investigation urgency: 0–14 Low, 15–85 Medium, 86–100 Top. Severity describes potential harm (Informational, Low, Medium or High). [Microsoft guidance](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases) · [Severity examples](../defender-lab-alert-triage/supporting-details.md#microsoft-defender-incident-scoring-and-severity).

## What is Attack Disruption?

Defender automatically takes protective action to limit a suspected attack. **Example:** Isolating a workstation suspected of spreading ransomware limits network communication while security management remains available.

**How it works:** Detect → Contain → Investigate → Recover. [Case 4](../defender-attack-disruption/incident-report.md) contains the confirmed isolation event; no separate isolation action was confirmed for Cases 2, 3 or 5. [Full explanation](supporting-details.md#what-is-attack-disruption).

## Disposition and next action

**Disposition:** Reported closed; closing notes record Benign Positive – Security Testing. Exact closure time, final classification field and complete recovery remain unverified.

**Next action:** Retain evidence and reconcile remaining recovery checks. Keep Case 4 isolation separate from this case.

## Defender dashboard and case evidence

### Figure 05 – Case details and saved closing notes

![Case 3 details and saved closing notes](screenshots/05_case_details.png)

[Additional screenshots and dashboard context](supporting-details.md#defender-dashboard-review--additional-evidence) · [Seven-step incident response](supporting-details.md#seven-step-incident-response) · [Full remediation and recovery review](supporting-details.md#remediation-actions-completed)

## Stakeholder email notification – Incident closure

[Example stakeholder email, including Defender case and incident IDs](supporting-details.md#stakeholder-email-notification--incident-closure). Example only; no email was sent.

**Evidence handling:** Public findings are sanitized. Original private case exports and account identifiers are excluded.

