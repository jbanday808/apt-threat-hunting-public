# Incident response actions: true, false or inconclusive

**Author:** James Banday

[Hunt walkthrough](../../threat-hunt/o-unc-103/README.md) · [TheHive-style report](incident-report.md) · [Preventive mitigations](mitigations/README.md) · [Seven-step incident response](README.md) · [Fine-tuned response KQL](queries/README.md)

**What is a threat hunt hypothesis?** A hypothesis is a specific question that can be tested against evidence. For example, an analyst may ask whether a known suspicious sign-in appeared in an approved account's records. Record whether the evidence supports the question, does not support it, or is inconclusive.

**What is incident response?** Incident response is a step-by-step process used to investigate and address a security incident. For example, a verified compromised computer may be isolated with approval and restored from clean evidence-backed backups. A recommendation is not a completed response action.

## Before you use these response procedures

1. Review the [hunt evidence](incident-report.md), hypothesis and current coverage.
2. Confirm the incident lead and authorized identity/service owners. Preserve the original records in the approved case.
3. In Defender **Investigation & response → Hunting → Advanced hunting**, select the connected Sentinel workspace.
4. Use the appropriate read-only query below; replace account/application placeholders and actual UTC timestamps. Record the results before recommending changes.

![Decision diagram: supported, not supported and inconclusive](../../threat-hunt/o-unc-103/diagrams/proactive-threat-hunt-decision.png)

## If the hypothesis is TRUE

**Meaning:** Verified evidence confirms unauthorized access or another security incident, not merely a suspicious login.

1. **Preparation:** Prepare policies, playbooks, evidence collection, contact procedures and recovery resources.
2. **Detection and reporting:** Identify suspicious activity, open a case, preserve evidence and notify stakeholders.
3. **Triage and analysis:** Validate scope, severity, initial access, lateral movement and reporting requirements.
4. **Containment:** Stop continuing unauthorized access while preserving evidence and limiting disruption.
5. **Eradication and remediation:** Remove persistence, correct weaknesses, revoke excess privileges and rotate compromised credentials.
6. **Recovery and validation:** Restore approved services, verify integrity and monitor for recurrence.
7. **Post-incident lessons learned:** Document the timeline, root cause and improvements; track follow-up actions.

See the [dedicated seven-step incident response guide](README.md) for the full process and plain-language explanations.

Escalate through the approved SOC/CSIRT and incident reporting process. Do not take production action without authorization. See [CISA's federal incident response playbook](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf), where applicable.

### Tools used and how the tools support the response

| Tool or software | Response purpose |
| --- | --- |
| Microsoft Azure Portal / Microsoft Entra ID | Review authentication, MFA, Conditional Access and application identities; authorized identity owners manage access. |
| Microsoft Sentinel / Log Analytics workspace | Collect and search security records in one place. |
| Microsoft Defender Advanced Hunting | Run KQL, investigate alerts and correlate account and application activity. |
| VirusTotal | Review permitted IP reputation as supporting context, not proof of compromise. |
| TheHive-style incident report | Document the evidence, decisions, timeline and action owners. The lab used a written report rather than a confirmed live TheHive deployment. |
| KQL | Filter, group, correlate and validate the available security records. |

### Step-by-step tool and query guide

| Stage | Tools and searches |
| --- | --- |
| Preparation | Entra ID, Sentinel and Defender: verify [sign-in coverage](../../detection-engineering/o-unc-103/queries/01_verify_sign_in_logs.kql), [Microsoft 365 coverage](../../detection-engineering/o-unc-103/queries/11_office_activity_coverage.kql) and [Graph coverage](../../detection-engineering/o-unc-103/queries/13_graph_activity_coverage.kql). |
| Detection and reporting | Defender Advanced Hunting: review [failed sign-ins](../../detection-engineering/o-unc-103/queries/03_failed_sign_ins.kql), [result counts](../../detection-engineering/o-unc-103/queries/06_sign_in_result_counts.kql) and open a case through the approved process. |
| Triage and analysis | Entra, Defender, VirusTotal: review [account timeline](../../detection-engineering/o-unc-103/queries/05_user_sign_in_timeline.kql), [background sign-ins](../../detection-engineering/o-unc-103/queries/12_noninteractive_sign_ins.kql), [application sign-ins](../../detection-engineering/o-unc-103/queries/04_service_principal_sign_ins.kql), [audit actors](../../detection-engineering/o-unc-103/queries/09_audit_initiating_actor.kql) and [mailbox activity](../../detection-engineering/o-unc-103/queries/10_office_activity.kql). |
| Containment | Authorized identity and incident leads use Entra/Defender to stop unauthorized access. KQL is read-only and does not contain an incident. |
| Eradication and remediation | Authorized owners use Entra and relevant security tools to remove unauthorized access. Verify [audit change details](../../detection-engineering/o-unc-103/queries/08_audit_change_details.kql). |
| Recovery and validation | Defender Advanced Hunting: check whether unexpected sign-ins or access continue after approved containment and recovery. |
| Post-incident lessons learned | TheHive-style report and authorized SOC workflows: record findings, tune detections and track remediation. |

### Fine-tuned KQL queries for a confirmed or suspected incident

The following are **additional read-only response templates**, not results from the completed lab. Use only authorized systems. Replace the account and application placeholders with authorized values and enter the actual UTC containment time. Set the appropriate time range in Advanced Hunting and verify data coverage before interpreting results.

#### Query 01 – MFA interruptions

[`01_mfa_interruption.kql`](queries/01_mfa_interruption.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType == "50074"
| project CreatedDateTime, UserPrincipalName, IPAddress, AppDisplayName, ResultDescription
```

**What the query does:** Shows sign-ins where required MFA was not completed. **Check:** Validate unfamiliar activity with the account owner and compare later successful sign-ins.

#### Query 02 – Affected identity timeline

[`02_affected_identity_timeline.kql`](queries/02_affected_identity_timeline.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project CreatedDateTime, IPAddress, AppDisplayName, ResultType, CorrelationId
| order by CreatedDateTime asc
```

**What the query does:** Builds an authentication timeline. **Check:** Compare time, IP, application and tracking ID with related evidence.

#### Query 03 – Credential and role changes

[`03_credential_and_role_changes.kql`](queries/03_credential_and_role_changes.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| where ActivityDisplayName has_any ("credential", "password", "role", "consent", "authentication", "user")
| project TimeGenerated, ActivityDisplayName, InitiatedBy, TargetResources, Result
```

**What the query does:** Finds relevant credential, permission or account changes. **Check:** Expand the changed properties and verify the actor and approved change.

#### Query 04 – Application resource access

[`04_application_resource_access.kql`](queries/04_application_resource_access.kql)

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(14d)
| where AppId == "REPLACE-WITH-AUTHORIZED-APP-ID"
| where ResponseStatusCode between (200 .. 299)
| project TimeGenerated, AppId, IPAddress, RequestMethod, RequestUri, ResponseStatusCode
```

**What the query does:** Shows successful cloud API requests by the selected application. **Check:** Review the resource, action and authorization. If Graph logs are unavailable, document the gap; success alone is not proof of data theft.

#### Query 05 – Sign-ins after containment

[`05_post_containment_sign_ins.kql`](queries/05_post_containment_sign_ins.kql)

```kusto
SigninLogs
| where CreatedDateTime >= datetime(2026-12-22T00:00:00Z)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| summarize Count=count() by IPAddress, ResultType
```

**What the query does:** Compares sign-in outcomes after containment. **Check:** Replace the example UTC timestamp with the actual action time, verify expected service activity and review noninteractive/session and resource logs for recurrence.

#### Query 06 – Repeated MFA interruptions

[`06_repeated_mfa_interruptions.kql`](queries/06_repeated_mfa_interruptions.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(24h)
| where ResultType == "50074"
| summarize Attempts=count() by UserPrincipalName, IPAddress
| where Attempts >= 3
```

**What the query does:** Finds repeated MFA interruptions from the same account and source. **Check:** Three is an example threshold; compare with normal behavior before proposing an approved detection rule.

See the [full response query folder](queries/README.md) and the [14 original hunt queries](../../detection-engineering/o-unc-103/queries/README.md). No production containment, eradication or recovery was carried out in the training case.

## If the hypothesis is FALSE / not supported

**Meaning:** No supporting evidence was found within adequate, verified coverage, or observed activity was explained as authorized.

1. Document what was actually reviewed and any legitimate explanation.
2. Record the search results, confidence and coverage.
3. Retain validated intelligence and adjust approved monitoring when appropriate.
4. Close the scoped hunt and schedule a future review.

No evidence in the reviewed records does not mean the whole organization is free from compromise.

## If the result is INCONCLUSIVE

1. Document missing data or unresolved evidence.
2. Request the required logs from the authorized owner; review open alerts and unexplained sessions.
3. Escalate credible risk promptly.
4. Repeat the hunt and update the report.

**Actual lab outcome:** No confirmed compromise. The Microsoft 365 and Graph coverage gaps plus unresolved alert/IPv6 findings prevent a full all-clear. No response actions were taken.


## Final response handoff

Record the case ID, confirmed facts, unresolved findings, log coverage, approved response actions, validation results, and next owners/due dates. Use the [TheHive-style report](incident-report.md) and [seven-step process](README.md) as templates.
