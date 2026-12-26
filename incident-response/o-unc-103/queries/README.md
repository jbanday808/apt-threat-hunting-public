# Fine-tuned incident response KQL

[Incident response actions](../incident-response.md#if-the-hypothesis-is-true) · [Seven-step process](../README.md) · [Original proactive hunt KQL](../../../detection-engineering/o-unc-103/queries/README.md)

**What is KQL?** KQL (Kusto Query Language) is used to search and summarize data in Microsoft security tools. For example, an analyst can filter sign-in records to a particular time period and count them. A query only finds information present in the records being searched.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Before you begin

These six read-only response queries are for a confirmed or credible suspected incident. They were prepared after the practice hunt and were not executed in that case. No production incident or containment was confirmed.

1. Confirm the case scope and select the authorized Sentinel workspace in Defender Advanced Hunting.
2. Replace account and application placeholders; in Query 05, replace the example containment timestamp with the actual UTC action time.
3. Verify coverage for each table. Run the appropriate query and review the result with the incident lead.
4. Preserve private evidence and seek authorization before changing access, applying remediation or creating detection rules.

## Queries and response stages

| Query | Response stage | Plain-language purpose |
| --- | --- | --- |
| [01_mfa_interruption.kql](01_mfa_interruption.kql) | Detection and reporting | Shows sign-ins where the required additional verification was not completed. Investigate unfamiliar activity rather than treating every interruption as compromise. |
| [02_affected_identity_timeline.kql](02_affected_identity_timeline.kql) | Triage and analysis | Shows the affected account's authentication history in time order. Match events with other records to establish scope. |
| [03_credential_and_role_changes.kql](03_credential_and_role_changes.kql) | Triage and analysis / eradication | Narrows the audit review to potential credential, permission or account changes. Verify the actual modified properties and authorization. |
| [04_application_resource_access.kql](04_application_resource_access.kql) | Triage and analysis (only if Graph logs exist) | Shows successful cloud API requests by the application. Inspect what was accessed; a successful response alone does not prove data theft. |
| [05_post_containment_sign_ins.kql](05_post_containment_sign_ins.kql) | Recovery and validation | Compares sign-in outcomes after the actual containment timestamp. Investigate any unexpected successful activity; also check noninteractive sessions and resource logs. |
| [06_repeated_mfa_interruptions.kql](06_repeated_mfa_interruptions.kql) | Post-incident lessons learned | Finds multiple MFA interruptions from the same source within the chosen period. Three is an example threshold; tune it using normal activity before considering a detection rule. |

## Validate and hand off

Record the queried period, affected accounts/applications, relevant event IDs, result counts, verified actions and unresolved gaps. The example threshold of three MFA interruptions is not a confirmed attack or a production alert rule. Review normal activity before tuning a threshold.
