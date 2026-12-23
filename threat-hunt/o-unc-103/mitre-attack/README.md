# MITRE ATT&CK mapping: O-UNC-103 identity hunt

[Back to hunt walkthrough](../README.md) · [Hunt report](../incident-response/incident-report.md)

**Scope:** Only techniques supported by the campaign reporting or relevant potential techniques specifically considered during this hunt are listed. Public reporting is not proof that the technique occurred in the reviewed tenant.

## Campaign-reported behavior

These mappings are based on [Okta's O-UNC-103 report](https://www.okta.com/en-in/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/). The ATT&CK IDs are analyst mappings, not a vendor-confirmed attribution.

| Tactic | Technique | Plain-language meaning | Status in this hunt |
| --- | --- | --- | --- |
| Initial access | [T1078.004 – Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | An attacker uses a compromised cloud account. | **Not confirmed.** Reviewed [interactive sign-ins](../screenshots/06_sign_in_result_counts.png) and incomplete MFA. Expected network activity explained some records. |
| Defense evasion / lateral movement | [T1550.001 – Application Access Token](https://attack.mitre.org/techniques/T1550/001/) | An attacker uses a compromised application access token to access resources. | **Not confirmed.** Reviewed [service principal sign-ins](../screenshots/04_service_principal_no_results.png) and [background sign-ins](../screenshots/13_noninteractive_sign_ins.png). Public reporting describes compromised API/session tokens; an exact token type or theft was not established in this lab. |

## Techniques the attacker could use

Potential follow-on techniques relevant to the identity-compromise hypothesis. The hunt did not confirm execution or establish that O-UNC-103 used each specific technique.

| Tactic | Technique | Plain-language meaning | Status in this hunt |
| --- | --- | --- | --- |
| Persistence / privilege escalation | [T1098.001 – Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | Adds an unauthorized credential to maintain access. | **Could use; not confirmed.** [Directory audit](../screenshots/09_audit_initiating_actor.png) showed ordinary-looking updates; review modified properties. |
| Persistence / privilege escalation | [T1098.003 – Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) | Adds unauthorized permissions to gain more access. | **Could use; not confirmed.** Account changes were reviewed; unauthorized cloud role assignment was not established. |
| Collection | [T1114.002 – Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) | Accesses or collects email without authorization. | **Could use; not assessed.** [Microsoft 365 audit coverage](../screenshots/11_office_activity_coverage.png) returned zero records. |

## Confirmed techniques in the reviewed tenant

**None.** A failed authentication, an empty query or a routine administrative change is not sufficient evidence of adversary behavior. The hunt did not confirm O-UNC-103 compromise; additional investigation and complete resource-audit coverage are required to resolve the remaining uncertainty.
