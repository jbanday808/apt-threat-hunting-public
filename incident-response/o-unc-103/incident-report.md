# TheHive-style hunt report: O-UNC-103 identity activity in an authorized Microsoft environment

**Category:** [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a training label only. No production incident was confirmed; no incident severity or threat-actor attribution was assigned.

**Summary:** On **December 22, 2026 HST (December 23 UTC)**, the **Cyber Threat Hunter** used Microsoft Defender Advanced Hunting to analyze Entra ID and Sentinel records, including repeated sign-ins and an incomplete MFA challenge. Two reviewed IPv4 sources had expected network explanations and zero VirusTotal vendor detections. No unauthorized access or O-UNC-103 activity was confirmed in the available records. The hunt was documented as **CAT 0: Training and Exercises**.

**Hunt ID:** PH-20261222-01

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## The 5 Ws

- **Who:** The Cyber Threat Hunter (James Banday) reviewed an authorized account and its available records. No adversary was identified.
- **What:** Investigated interactive and noninteractive sign-ins, MFA failures, application identities, IP context, directory changes and cloud audit coverage.
- **When:** December 22 HST / December 23 UTC. The Entra portal used a seven-day rolling filter. The KQL searches used a 14-day rolling lookback during the session. Exact fixed UTC start/end times were not exported; the review is not a claim of continuous coverage.
- **Where:** An authorized Microsoft tenant using Entra, Defender Advanced Hunting with an existing Sentinel workspace, and permitted IP reputation checks. Private identifiers and network ownership details are omitted.
- **Why:** Determine whether available evidence supported the hypothesis that compromised credentials were used to access sensitive Microsoft resources.

## How to reproduce the report

1. Follow the [12-step hunt guide](../../threat-hunt/o-unc-103/README.md) in an authorized Microsoft environment using the [14 KQL files](../../detection-engineering/o-unc-103/queries/README.md).
2. Record the selected account, workspace, actual UTC time range and data-source coverage in the private case.
3. Export relevant search results and validate each candidate against trusted records or an authorized owner.
4. Separate confirmed facts, legitimate explanations, unresolved leads and missing evidence. Publish only redacted evidence.

## Evidence and limits

| Check | What was found | What it means / limitations |
| --- | --- | --- |
| [Interactive sign-ins](../../threat-hunt/o-unc-103/screenshots/06_sign_in_result_counts.png) | Six groups: 44 successful records, four nonzero-result records (50074 and 50140). | Actual authorization for every event or account compromise. |
| [Failed sign-ins](../../threat-hunt/o-unc-103/screenshots/03_failed_sign_ins.png) | A detailed failure record showed password accepted, MFA not completed, Conditional Access failure and error 50074. | Successful access or malicious intent for that event. |
| [Network reputation](../../threat-hunt/o-unc-103/screenshots/07_ip_reputation_check_a.png) / [second check](../../threat-hunt/o-unc-103/screenshots/12_ip_reputation_check_b.png) | Two IPv4 reputation checks displayed 0/92 detections. The analyst recognized the home network and explained the other as authorized remote desktop activity. | Reputation or network ownership alone does not prove authorization. Additional IPv6 records were not independently validated. |
| [IP entity context](../../threat-hunt/o-unc-103/screenshots/05_sign_in_timeline_ip_context.png) | One active medium-severity alert in one case was visible. | Its details, cause and disposition were not reviewed; it is not proof of compromise. |
| [Service principal view](../../threat-hunt/o-unc-103/screenshots/04_service_principal_no_results.png) | No rows returned in the seven-day portal view. | Absence of application or token abuse. |
| [Directory audit](../../threat-hunt/o-unc-103/screenshots/08_audit_activity.png) / [initiators](../../threat-hunt/o-unc-103/screenshots/09_audit_initiating_actor.png) | 16 matching records; examples show user/licensing changes initiated by Microsoft authentication and licensing services. | Every changed property or authorization was not independently verified. |
| [Noninteractive sign-ins](../../threat-hunt/o-unc-103/screenshots/13_noninteractive_sign_ins.png) | 12 grouped rows: 1,500 records with result 0 and 25 with other result codes. | Proof that every session, token or source IP was legitimate. |
| [Microsoft 365 coverage](../../threat-hunt/o-unc-103/screenshots/11_office_activity_coverage.png) | 0 audit records in the queried period. | Mailbox/file activity could not be determined from this table. |
| [Microsoft Graph coverage](../../threat-hunt/o-unc-103/screenshots/14_graph_activity_coverage.png) | 0 Graph activity records in the queried period. | API resource access could not be determined from this table. |

**Evidence timeline:** Verify sign-in coverage → review success/failure and service principal view → group one account's activity → validate network context → review directory changes → check M365 coverage → review noninteractive activity → check Graph coverage.

## Disposition

**Scoped training walkthrough complete. Hypothesis not supported by available evidence; overall impact assessment remains inconclusive.** No confirmed compromise or O-UNC-103 attribution. High confidence in the specific displayed counts; incomplete confidence in coverage and unauthorized-access assessment. No containment or remediation was performed. [ATT&CK mapping](../../threat-hunt/o-unc-103/mitre-attack/README.md) describes techniques considered, not confirmed.

## Follow-up and handoff

**Next action:** Authorized owner should review the medium alert, validate IPv6/session context and modified properties, and verify cloud audit collection and retention. Escalate any corroborated unauthorized activity through the approved response process.

**Handoff:** “No confirmed unauthorized access in the reviewed sample; incomplete MFA and account changes were reviewed, two network sources had expected explanations, and Microsoft 365/Graph audit coverage was missing. One alert and additional source addresses require follow-up.”

[Hunt walkthrough](../../threat-hunt/o-unc-103/README.md) · [Preventive mitigations](mitigations/README.md) · [Incident response actions](incident-response.md) · [ATT&CK mapping](../../threat-hunt/o-unc-103/mitre-attack/README.md)
