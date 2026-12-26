# Example incident report: Unauthorized clinical-trial mailbox access

**Synthetic training example.** No real persons, tenants, customer evidence, or patient data.  
**Case:** EX-APT29-01 | **Severity:** High (illustrative) | **Status:** Contained; impact review open  
**Technical lead:** Cyber Defense | **Next update:** 14:00 UTC on Day 1

For the actual APT29 public-source review and its separate disposition, use the [December 6 report](../../threat-hunt/APT29/public-threat-hunt-2026-12-06.md). The events and response actions below belong only to this example.

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## Executive summary

A researcher’s account was used to access a shared study mailbox without authorization. Investigators linked the access to an unexpected device-code session and found an unauthorized registration on the same account. Responders blocked the identity, revoked sessions and disabled the suspicious device. No unauthorized access was seen in covered records after containment through the 12:00 UTC checkpoint. External disclosure is not established. APT29 tradecraft informed the hunt, but actor attribution is unconfirmed.

## UTC timeline and evidence

| Time | Observation | Example evidence reference |
| --- | --- | --- |
| Day 1, 09:12 | Successful device-code sign-in for the researcher was outside approved usage. | Native Entra sign-in S-021 |
| 09:19 | A device was registered to the same user object. It did not match inventory or an approved ticket; the user denied initiating registration through a verified channel. | Entra directory audit A-087; owner validation note V-004 |
| 09:41 | Exchange logged message access to a study mailbox. Available session context linked the sign-in and mailbox activity, rather than relying on source IP alone. | Purview record M-104 and analyst correlation C-006 |
| 10:05 | Incident commander approved blocking the user and revoking sessions; IAM disabled the unauthorized device registration. | Decision D-003; approved change CH-014 |
| 12:00 | IAM verified that new unapproved sign-ins were blocked; the messaging owner found no further unauthorized access in records available at that checkpoint. | Verification V-012; note ingestion delay before declaring absence |

## Scope, confidence and remaining questions

- **Confirmed:** unauthorized account use, unapproved device registration and mailbox access in the observed session. Scope currently includes one account, one registration and one mailbox; that is the known minimum, not a proven ceiling.
- **Unresolved:** initial lure and whether files or message content were disclosed outside the organization. The process and network history of the researcher’s off-network device was incomplete; investigation continues.
- **Not established:** app-only access, OT impact or named-actor attribution. Reviewed grants did not reveal an unauthorized application change for the known case identities. A shared address from a second account was explained by VPN egress and excluded after identity checks.
- **Evidence handling:** raw exports and hash/custody manifest stay in the restricted case store. This example uses fabricated evidence IDs only.

## Recovery and corrective actions

| Owner | Due | Action and closure evidence |
| --- | --- | --- |
| IAM | Day 1 | Restore approved access from a managed device after credentials and authentication factors are reviewed; owner confirms legitimate access and continued denial of unauthorized access. |
| Messaging/DFIR | Day 2 | Reconcile native mailbox records, record coverage and document data categories potentially involved; share only with authorized reviewers. |
| Legal/Privacy | Day 2 checkpoint | Assess notification obligations and record rationale as facts develop. |
| Detection engineering | Day 7 | Replay synthetic affected and routine enrollment cases; document expected results and first-week noise. |
| IAM engineering | Day 14 | Evaluate device-code restrictions in report-only mode, test critical workflows, and document exceptions and owners. |

**Close only after:** approved access and normal workflows are verified; impact assessment and evidence limitations are recorded; follow-ups have owners; and there is an agreed monitoring window with a named on-call responder.
