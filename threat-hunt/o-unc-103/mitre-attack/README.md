# MITRE ATT&CK mapping: O-UNC-103 identity hunt

[Back to hunt walkthrough](../README.md) · [Hunt report](../../../incident-response/o-unc-103/incident-report.md)

**Scope:** Only techniques supported by the campaign reporting or relevant potential techniques specifically considered during this hunt are listed. Public reporting is not proof that the technique occurred in the reviewed tenant.

**What is MITRE ATT&CK?** MITRE ATT&CK is a reference that describes known attacker behaviors. For example, it includes a technique for using a valid account without authorization. A tactic is the attacker's goal; a technique is how that goal may be pursued. A mapping alone does not prove local activity.

## How to use the mapping

1. Read the [campaign intelligence](https://sec.okta.com/articles/state-aligned-artex-operator-targets-chipmakers-media/) and identify relevant observed behavior.
2. Open the linked [hunt queries](../../../detection-engineering/o-unc-103/queries/README.md) and evidence screenshots; compare the actual behavior with the technique definition.
3. Record each technique as campaign-reported, potential, confirmed in your own evidence, or not assessed. Missing logs or a suspicious event alone do not confirm a technique.

## MITRE ATT&CK mapping

The following techniques were used to guide the hunt based on [O-UNC-103 campaign reporting](https://sec.okta.com/articles/state-aligned-artex-operator-targets-chipmakers-media/) and potential follow-on behavior.

| Tactic | Technique | Plain-language meaning | Hunt status |
| --- | --- | --- | --- |
| Initial access | [T1078.004 – Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | Uses compromised cloud credentials. | Campaign-reported behavior; not confirmed in the reviewed tenant. |
| Defense evasion / lateral movement | [T1550.001 – Application Access Token](https://attack.mitre.org/techniques/T1550/001/) | Uses compromised application tokens to access resources. | Campaign-reported token abuse; not confirmed in the reviewed tenant. |
| Persistence / privilege escalation | [T1098.001 – Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | Adds unauthorized credentials to maintain access. | Potential technique; not confirmed. |
| Persistence / privilege escalation | [T1098.003 – Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) | Adds unauthorized permissions to expand access. | Potential technique; not confirmed. |
| Collection | [T1114.002 – Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) | Collects email without authorization. | Potential technique; not assessed because mailbox audit records were unavailable. |

**Confirmed techniques in this hunt: None.** Evidence references and limitations are listed below.

## Campaign-reported behavior: evidence reviewed

- **T1078.004:** [Interactive sign-in results](../screenshots/06_sign_in_result_counts.png) and incomplete MFA; expected network activity explained some records.
- **T1550.001:** [Service principal sign-ins](../screenshots/04_service_principal_no_results.png) and [noninteractive sign-ins](../screenshots/13_noninteractive_sign_ins.png); public reporting describes compromised API/session tokens, but token theft was not established in the hunt.

## Potential techniques: evidence and limitations

- **T1098.001:** [Directory audit records](../screenshots/09_audit_initiating_actor.png) showed ordinary-looking updates; modified properties still require validation.
- **T1098.003:** Account changes were reviewed; no unauthorized cloud role assignment was established.
- **T1114.002:** [Microsoft 365 audit coverage](../screenshots/11_office_activity_coverage.png) returned zero records, so email collection could not be assessed.

## Handoff

Use the table and the evidence references to record the technique ID, investigation status and any unresolved data gaps in your incident report. Do not assign adversary attribution without corroboration.

The ATT&CK IDs are analyst mappings informed by [Okta's primary report](https://www.okta.com/en-in/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/), not vendor-confirmed technique attribution. No adversary techniques were confirmed in the reviewed tenant.
