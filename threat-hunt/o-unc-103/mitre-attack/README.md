# MITRE ATT&CK mapping: O-UNC-103 identity hunt

[Back to hunt walkthrough](../README.md) · [Hunt report](../incident-response/incident-report.md)

**Purpose:** Map relevant behaviors to MITRE ATT&CK for defensive hunting. Campaign reporting informs the hypothesis; a technique under consideration is not a confirmed attack in the reviewed tenant.

| Tactic | Technique | Plain-language meaning | Evidence searched / status |
| --- | --- | --- | --- |
| Initial access / persistence | [T1078.004 – Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | Someone uses existing cloud account credentials without authorization. | [Interactive sign-ins](../screenshots/06_sign_in_result_counts.png); incomplete MFA event and expected network context; unauthorized access not confirmed. |
| Defense evasion / lateral movement | [T1550.001 – Application Access Token](https://attack.mitre.org/techniques/T1550/001/) | A stolen application token is used to access cloud services. | [Service principal view](../screenshots/04_service_principal_no_results.png) and [noninteractive logs](../screenshots/13_noninteractive_sign_ins.png); token abuse not confirmed. |
| Persistence / privilege escalation | [T1098.001 – Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | An unauthorized credential is added to an existing account or application. | [Directory audit records](../screenshots/09_audit_initiating_actor.png); no unauthorized addition confirmed; review modified properties. |
| Persistence / privilege escalation | [T1098.003 – Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/) | Extra privileges are assigned to maintain or expand access. | Account changes reviewed; unauthorized role assignment not confirmed. |
| Collection | [T1114.002 – Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) | Email is collected from online mail systems without authorization. | [OfficeActivity coverage](../screenshots/11_office_activity_coverage.png) was zero; not assessed from available logs. |

**Conclusion:** All rows are investigative hypotheses or relevant behaviors, not verified adversary technique executions. [Okta primary report](https://sec.okta.com/articles/state-aligned-artex-operator-targets-chipmakers-media/) provides the threat context.
