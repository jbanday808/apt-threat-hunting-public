# TheHive-style hunt report: O-UNC-103 identity activity in an authorized Microsoft environment

**Category:** [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a training label only. No production incident was confirmed; no incident severity or threat-actor attribution was assigned.

**Summary:** On **December 22, 2026 HST (December 23 UTC)**, the **Cyber Threat Hunter** reviewed Microsoft Entra and Sentinel data through Microsoft Defender Advanced Hunting. Repeated sign-in activity was investigated, including an incomplete MFA event. Two reviewed IPv4 network sources had plausible, analyst-confirmed operational explanations and neither received a vendor detection in the captured VirusTotal checks. The hunt produced no confirmed evidence of unauthorized access or O-UNC-103 activity. Additional IPv6 activity and a visible medium alert remain unreviewed; Microsoft 365 and Graph audit records were unavailable in the queried period. The hunt was documented as **CAT 0: Training and Exercises**; no production incident was confirmed.

## The 5 Ws

- **Who:** The Cyber Threat Hunter (James Banday) reviewed an authorized account and its available records. No adversary was identified.
- **What:** Investigated interactive and noninteractive sign-ins, MFA failures, application identities, IP context, directory changes and cloud audit coverage.
- **When:** December 22 HST / December 23 UTC. The Entra portal used a seven-day rolling filter. The KQL searches used a 14-day rolling lookback during the session. Exact fixed UTC start/end times were not exported; the review is not a claim of continuous coverage.
- **Where:** An authorized Microsoft tenant using Entra, Defender Advanced Hunting with an existing Sentinel workspace, and permitted IP reputation checks. Private identifiers and network ownership details are omitted.
- **Why:** Determine whether available evidence supported the hypothesis that compromised credentials were used to access sensitive Microsoft resources.

## Evidence and limits

| Check | Verified finding | What it does not establish |
| --- | --- | --- |
| [Interactive sign-ins](../screenshots/06_sign_in_result_counts.png) | Six groups: 44 successful records, four nonzero-result records (50074 and 50140). | Actual authorization for every event or account compromise. |
| [Failed sign-ins](../screenshots/03_failed_sign_ins.png) | A detailed failure record showed password accepted, MFA not completed, Conditional Access failure and error 50074. | Successful access or malicious intent for that event. |
| [Network reputation](../screenshots/07_ip_reputation_check_a.png) / [second check](../screenshots/12_ip_reputation_check_b.png) | Two IPv4 reputation checks displayed 0/92 detections. The analyst recognized the home network and explained the other as authorized remote desktop activity. | Reputation or network ownership alone does not prove authorization. Additional IPv6 records were not independently validated. |
| [IP entity context](../screenshots/05_sign_in_timeline_ip_context.png) | One active medium-severity alert in one case was visible. | Its details, cause and disposition were not reviewed; it is not proof of compromise. |
| [Service principal view](../screenshots/04_service_principal_no_results.png) | No rows returned in the seven-day portal view. | Absence of application or token abuse. |
| [Directory audit](../screenshots/08_audit_activity.png) / [initiators](../screenshots/09_audit_initiating_actor.png) | 16 matching records; examples show user/licensing changes initiated by Microsoft authentication and licensing services. | Every changed property or authorization was not independently verified. |
| [Noninteractive sign-ins](../screenshots/13_noninteractive_sign_ins.png) | 12 grouped rows: 1,500 records with result 0 and 25 with other result codes. | Proof that every session, token or source IP was legitimate. |
| [Microsoft 365 coverage](../screenshots/11_office_activity_coverage.png) | 0 audit records in the queried period. | Mailbox/file activity could not be determined from this table. |
| [Microsoft Graph coverage](../screenshots/14_graph_activity_coverage.png) | 0 Graph activity records in the queried period. | API resource access could not be determined from this table. |

**Evidence timeline:** Verify sign-in coverage → review success/failure and service principal view → group one account's activity → validate network context → review directory changes → check M365 coverage → review noninteractive activity → check Graph coverage.

## MITRE ATT&CK mapping

The following techniques were used to guide the hunt based on [O-UNC-103 campaign reporting](https://sec.okta.com/articles/state-aligned-artex-operator-targets-chipmakers-media/) and potential follow-on behavior.

| Tactic | Technique | Plain-language meaning | Hunt status |
| --- | --- | --- | --- |
| Initial access | [T1078.004 – Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | Uses compromised cloud credentials. | Campaign-reported behavior; not confirmed in the reviewed tenant. |
| Defense evasion / lateral movement | [T1550.001 – Application Access Token](https://attack.mitre.org/techniques/T1550/001/) | Uses compromised application tokens to access resources. | Campaign-reported token abuse; not confirmed in the reviewed tenant. |
| Persistence / privilege escalation | [T1098.001 – Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | Adds unauthorized credentials to maintain access. | Potential technique; not confirmed. |
| Persistence / privilege escalation | [T1098.003 – Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) | Adds unauthorized permissions to expand access. | Potential technique; not confirmed. |
| Collection | [T1114.002 – Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) | Collects email without authorization. | Potential technique; not assessed because mailbox audit records were unavailable. |

**Confirmed techniques in this hunt: None.** See the [full MITRE ATT&CK mapping](../mitre-attack/README.md) for evidence references and limitations.

## Disposition

**Scoped training walkthrough complete. Hypothesis not supported by available evidence; overall impact assessment remains inconclusive.** No confirmed compromise or O-UNC-103 attribution. High confidence in the specific displayed counts; incomplete confidence in coverage and unauthorized-access assessment. No containment or remediation was performed. [ATT&CK mapping](../mitre-attack/README.md) describes techniques considered, not confirmed.

**Next action:** Authorized owner should review the medium alert, validate IPv6/session context and modified properties, and verify cloud audit collection and retention. Escalate any corroborated unauthorized activity through the approved response process.

**Handoff:** “No confirmed unauthorized access in the reviewed sample; incomplete MFA and account changes were reviewed, two network sources had expected explanations, and Microsoft 365/Graph audit coverage was missing. One alert and additional source addresses require follow-up.”

[Hunt walkthrough](../README.md) · [Preventive mitigations](../mitigations/README.md) · [Incident response actions](incident-response.md) · [ATT&CK mapping](../mitre-attack/README.md)
