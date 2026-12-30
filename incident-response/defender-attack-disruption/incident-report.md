# ID 4: Compromised device (attack disruption)

[Incident Response](../README.md) · [Case 3](../defender-lab-alert-triage/incident-report.md) · [Case 5](../defender-suspicious-endpoint-activity/incident-report.md)

**Author:** James Banday | **Environment:** Authorized cybersecurity training lab | **Tool:** Microsoft Defender XDR

## Incident Response Summary

Microsoft Defender automatically isolated one lab endpoint on December 29, 2026. Case 4 (Incident 146) concerns the earlier isolation event, distinct from Cases 3 and 5. The case details show automatic resolution after all associated alerts were resolved. The specific detection trigger and complete recovery remain unverified.

| Evidence | Recorded finding |
|---|---|
| Case ID | 4 |
| Incident ID | 146 |
| Incident category | SuspiciousActivity (Suspicious Activity) |
| Severity | High |
| Priority score | 59 (Medium priority), observed in the case screenshot |
| Status | Closed |
| Classification | Not Set |
| Containment | Device isolation completed by automatic attack disruption |
| Closure | Automatically resolved when all associated alerts were resolved |

**Category vs. classification:** The category describes suspicious behavior reported by Defender. The classification records the investigation outcome. The menu contains Not Set, True Positive, Benign Positive and False Positive; SuspiciousActivity is a separate category, not a classification choice.

## Timeline of events

All times use Hawaii Standard Time (HST, UTC−10).

| Date | Time | Recorded event |
|---|---|---|
| Dec 29, 2026 | 4:23:50–4:27:51 PM | First and last activity in the incident action details. |
| Dec 29, 2026 | 4:33 PM | Case created; automated endpoint isolation submitted and recorded as completed. |
| Dec 29, 2026 | 5:07 PM | Latest update displayed in case details. Closing notes report automatic resolution after all alerts were resolved; exact closure timestamp is not established by the screenshot. |
| Dec 29, 2026 | Later that evening | Closed status, High severity and Not Set classification observed. The operator previously reported removing the lab VM. |

## Findings and response

- Confirmed device isolation in the Defender action record.
- Reviewed the case details and automatic resolution note.
- Preserved the distinction between case status, incident category and investigation classification.
- Recorded operator-reported VM decommissioning. No live recovery validation remains available.
- The case does not establish an unauthorized attack, the precise detection trigger, or complete remediation. Keep historical evidence available for review.

**Why It Matters:** Automatic containment helps limit potential damage. Automatic closure describes the portal workflow, not proof of a benign detection or a recovered device.

[Microsoft Learn – Automatic attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption) · [Microsoft Learn – Manage incident cases](https://learn.microsoft.com/en-us/defender-xdr/manage-incident-cases)

**Evidence handling:** Private endpoint, tenant, account and individual alert identifiers are excluded from the public report.
