# ID 4: Compromised device (attack disruption)

[Incident Response](../README.md) · [Detailed supporting report](supporting-details.md)

**Microsoft Defender:** [Case ID 4](https://security.microsoft.com/casesv2/incident/4) | Incident ID 146. Authorized portal access required.

**Author:** James Banday | Authorized cybersecurity training

## Incident Response Summary

**Category:** Suspicious Activity; High severity. Authorized lab endpoint; the detection trigger is unconfirmed.

**Summary:** On **December 29, 2026 HST**, Defender automatically isolated one Windows training endpoint. Case 4 contained **two High severity EDR alerts** and automatically closed with both alerts resolved.

**What is an incident report?** A written record of a security investigation and its findings.

**How to read the results:** Verified findings are separate from unconfirmed activity.

## The 5 Ws

- **Who:** Cyber Threat Hunter.
- **What:** Automatic isolation and EDR alert review.
- **When:** Dec 29, 4:23:50–4:27:51 PM HST.
- **Where:** One Windows training endpoint.
- **Why:** Verify containment and closure.

## Key findings and response

- Priority score **59/100 (Medium)**; both High severity alerts resolved, **0/2 active**.
- Completed automatic isolation verified in Action Center; operator later reported VM deletion.
- Export listed no evidence entries or MITRE ATT&CK tactics. No precise detection trigger established.
- Classification and determination remain Not Set/Unknown.

## Timeline of events

All times HST (UTC−10).

| Date and time | Event |
|---|---|
| Dec 29, 4:23:50–4:27:51 PM | Suspicious activity recorded. |
| Dec 29, 4:33 PM | Automatic device isolation completed. |
| Dec 29, 4:33:40 PM | Case created. |
| Dec 29, 5:05:18 PM | Automatic resolution recorded after both alerts resolved. |
| Dec 29, 5:07:34 PM | Priority score reached 59. |
| Dec 29, by ~5:53 PM | Operator reported VM deletion. |
| Dec 29, 7:01 PM | Export confirmed Closed; zero active alerts; unknown classification. |

[Full timeline with all 21 case-management activity records](supporting-details.md#timeline-of-events).

## Microsoft Defender incident scoring and severity

Priority score measures investigation urgency: 0–14 Low, 15–85 Medium, 86–100 Top. Severity describes potential harm (Informational, Low, Medium or High). [Microsoft guidance](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases) · [Severity examples](../defender-lab-alert-triage/supporting-details.md#microsoft-defender-incident-scoring-and-severity).

## What is Attack Disruption?

Defender automatically takes protective action to limit a suspected attack. **Example:** Isolating a workstation suspected of spreading ransomware limits network communication while security management remains available.

**How it works:** Detect → Contain → Investigate → Recover. [Case 4](../defender-attack-disruption/incident-report.md) contains the confirmed isolation event; no separate isolation action was confirmed for Cases 2, 3 or 5. [Full explanation](supporting-details.md#what-is-attack-disruption).

## Disposition and next action

**Disposition:** Automatically closed; containment verified, but detection trigger and complete recovery remain unverified.

**Next action:** Preserve historical evidence; review the cause independently before assigning any classification.

## Supporting evidence

[Verified containment and response details](supporting-details.md#findings-and-response) · [Case 3](../defender-lab-alert-triage/incident-report.md) · [Case 5](../defender-suspicious-endpoint-activity/incident-report.md)

**Evidence handling:** Public findings are sanitized. Original private case exports and account identifiers are excluded.

