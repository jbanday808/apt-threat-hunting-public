# ID 2: WannaCrypt ransomware detected

[Incident Response](../README.md) · [Detailed supporting report](supporting-details.md)

**Microsoft Defender:** [Case ID 2](https://security.microsoft.com/casesv2/incident/2) | Incident ID 126. Authorized portal access required.

**Author:** James Banday | Authorized cybersecurity training

## Incident Response Summary

**Category:** Ransomware; Medium severity. [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) (authorized lab); [CAT 3 – Unsuccessful Activity Attempt (Event)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52) is an illustrative label, not a formal intrusion designation.

**Summary:** On **December 25, 2026 HST**, Defender detected one WannaCry-associated file. A matching SHA-256, reported manual removal and completed antivirus scan supported the investigation. **Case 2 closed as Benign Positive – Security Testing** with zero active alerts.

**What is an incident report?** A written record of a security investigation and its findings.

**How to read the results:** Verified findings are separate from unconfirmed activity.

## The 5 Ws

- **Who:** Cyber Threat Hunter.
- **What:** WannaCry file detection and response.
- **When:** Dec 25, 8:15 AM–8:18 PM HST.
- **Where:** One Windows training endpoint.
- **Why:** Verify the detection and assess impact.

## Key findings and response

- One Medium alert resolved; last recorded priority score **61/100 (Medium)**.
- Four file evidence entries remained marked **Active** in the export; quarantine was not verified.
- 16 evidence files verified; four training-image files recovered.
- No successful ransomware execution, encryption or production compromise confirmed.

## Timeline of events

All times HST (UTC−10).

| Date and time | Event |
|---|---|
| Dec 25, 8:15 AM | First recorded alert. |
| Dec 25, 8:18:02 PM | Case created. |
| Dec 25, 8:29:25 PM | Priority score reached 61. |
| Dec 25, 8:57:36–9:30:34 PM | Full antivirus scan completed. |
| Dec 25, 10:11:51 PM | Benign Positive – Security Testing recorded. |
| Dec 25, 10:39:27 PM | Case closed. |
| Dec 29, 7:00 PM | Final export: zero active alerts; four Active evidence entries. |

[Full timeline with all 10 case-management activity records](supporting-details.md#timeline-of-events).

## Microsoft Defender incident scoring and severity

Priority score measures investigation urgency: 0–14 Low, 15–85 Medium, 86–100 Top. Severity describes potential harm (Informational, Low, Medium or High). [Microsoft guidance](https://learn.microsoft.com/en-us/defender-xdr/prioritize-incident-cases) · [Severity examples](../defender-lab-alert-triage/supporting-details.md#microsoft-defender-incident-scoring-and-severity).

## What is Attack Disruption?

Defender automatically takes protective action to limit a suspected attack. **Example:** Isolating a workstation suspected of spreading ransomware limits network communication while security management remains available.

**How it works:** Detect → Contain → Investigate → Recover. [Case 4](../defender-attack-disruption/incident-report.md) contains the confirmed isolation event; no separate isolation action was confirmed for Cases 2, 3 or 5. [Full explanation](supporting-details.md#what-is-attack-disruption).

## Disposition and next action

**Disposition:** Case closed; the known sample was reported removed and a full scan completed. Complete artifact remediation remains unverified.

**Next action:** Preserve the report, reconcile outstanding file action records and use a fresh isolated lab for future training.

## Supporting evidence

[Detailed evidence and root cause](supporting-details.md#evidence-and-limitations) · [Defender follow-up and screenshots](../../dynamic-analysis/wannacry/README.md#follow-up--defender-xdr-detection-and-case-closure) · [Evidence figures](../../malware/wannacry/screenshots/README.md) · [Seven-step incident response](incident-response.md)

**Evidence handling:** Public findings are sanitized. Original private case exports and account identifiers are excluded.

