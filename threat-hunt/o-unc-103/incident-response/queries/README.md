# Fine-tuned incident response KQL

[Mitigations and incident response](../mitigations-and-incident-response.md#if-the-hypothesis-is-true) · [Seven-step process](../README.md) · [Original proactive hunt KQL](../../queries/README.md)

These six read-only templates are for an authorized investigation or response. They were prepared after the lab; the original hunt did not confirm compromise and the response searches were not executed. Replace example identities, application IDs and UTC containment time before use. Verify table coverage and do not turn a draft threshold into a production alert without approval.

| Query | Response stage | Plain-language purpose |
| --- | --- | --- |
| [01_mfa_interruption.kql](queries/01_mfa_interruption.kql) | Detection and reporting | Shows sign-ins where the required additional verification was not completed. Investigate unfamiliar activity rather than treating every interruption as compromise. |
| [02_affected_identity_timeline.kql](queries/02_affected_identity_timeline.kql) | Triage and analysis | Shows the affected account's authentication history in time order. Match events with other records to establish scope. |
| [03_credential_and_role_changes.kql](queries/03_credential_and_role_changes.kql) | Triage and analysis / eradication | Narrows the audit review to potential credential, permission or account changes. Verify the actual modified properties and authorization. |
| [04_application_resource_access.kql](queries/04_application_resource_access.kql) | Triage and analysis (only if Graph logs exist) | Shows successful cloud API requests by the application. Inspect what was accessed; a successful response alone does not prove data theft. |
| [05_post_containment_sign_ins.kql](queries/05_post_containment_sign_ins.kql) | Recovery and validation | Compares sign-in outcomes after the actual containment timestamp. Investigate any unexpected successful activity; also check noninteractive sessions and resource logs. |
| [06_repeated_mfa_interruptions.kql](queries/06_repeated_mfa_interruptions.kql) | Post-incident lessons learned | Finds multiple MFA interruptions from the same source within the chosen period. Three is an example threshold; tune it using normal activity before considering a detection rule. |
