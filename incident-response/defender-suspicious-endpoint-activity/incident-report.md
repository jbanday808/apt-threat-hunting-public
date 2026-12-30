# ID 5: Suspicious activity incident on one endpoint

[Incident Response](../README.md) · [Detailed supporting report](supporting-details.md)

**Microsoft Defender:** [Case ID 5](https://security.microsoft.com/casesv2/incident/5) | Incident ID 147. Authorized portal access required.

**Author:** James Banday | Authorized cybersecurity training

## Incident Response Summary

**Category:** Suspicious Activity; High severity. [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) describes the authorized lab context only.

**Summary:** On **December 29, 2026 HST**, Defender detected suspicious activity during authorized HTB Academy WinDbg lab preparation. Case 5 was **closed as Benign Positive – Security Testing** with both High severity alerts resolved and zero active alerts.

**What is an incident report?** A written record of a security investigation and its findings.

**How to read the results:** Verified findings are separate from unconfirmed activity.

## The 5 Ws

- **Who:** Cyber Threat Hunter.
- **What:** Two EDR alerts and classification review.
- **When:** Dec 29, 4:44:46–4:50:50 PM HST.
- **Where:** One Windows training endpoint.
- **Why:** Assess the alerts and document closure.

## Key findings and response

- Priority score **48/100 (Medium)**; two High severity EDR alerts resolved, **0/2 active**.
- No evidence entries or MITRE ATT&CK tactics listed in the case export.
- Earlier automatic isolation was verified in Case 4; a second isolation action was not confirmed.
- VM deletion reported by operator; exact trigger and complete recovery unverified.

## Timeline of events

All times HST (UTC−10).

| Date and time | Event |
|---|---|
| Dec 29, 4:33 PM | Earlier Case 4 isolation completed. |
| Dec 29, 4:44:46–4:50:50 PM | Case 5 alert activity. |
| Dec 29, 5:28:01 PM | Case created. |
| Dec 29, 5:31:01 PM | Priority score recorded at 48. |
| Dec 29, by ~5:53 PM | Operator reported deleting VM. |
| Dec 29, 6:02:39 PM | Case closed. |
| Dec 29, 6:15:51 PM | Benign Positive – Security Testing recorded. |
| Dec 29, 6:43 PM | Export confirmed two resolved alerts and zero active alerts. |

[Full timeline with all 12 case-management activity records](supporting-details.md#timeline-of-events).

## Microsoft Defender incident scoring and severity

Priority score measures investigation urgency: 0–14 Low, 15–85 Medium, 86–100 Top. Severity describes potential harm (Informational, Low, Medium or High). [Microsoft guidance](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases) · [Severity examples](../defender-lab-alert-triage/supporting-details.md#microsoft-defender-incident-scoring-and-severity).

## What is Attack Disruption?

Defender automatically takes protective action to limit a suspected attack. **Example:** Isolating a workstation suspected of spreading ransomware limits network communication while security management remains available.

**How it works:** Detect → Contain → Investigate → Recover. [Case 4](../defender-attack-disruption/incident-report.md) contains the confirmed isolation event; no separate isolation action was confirmed for Cases 2, 3 or 5. [Full explanation](supporting-details.md#what-is-attack-disruption).

## Disposition and next action

**Disposition:** Closed as Benign Positive – Security Testing; classification records the portal outcome, not independent proof of the detection trigger.

**Next action:** Preserve the historical evidence, review any related alerts independently and retain existing security protections.

## Case details – Supporting screenshots

### Figure 01 – Case identification and closure notes

![Case 5 details and closing notes](screenshots/01_case_details.png)

[Alternate case details capture](screenshots/02_case_closing_notes.png) · [Seven-step incident response](supporting-details.md#incident-response--step-by-step)

**Evidence handling:** Public findings are sanitized. Original private case exports and account identifiers are excluded.

