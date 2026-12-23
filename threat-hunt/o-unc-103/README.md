# O-UNC-103: Proactive identity threat hunt

**Author:** James Banday | **Hunt date:** December 22, 2026 HST (December 23 UTC) | **Case:** PH-20261222-01

[Threat-hunt index](../README.md) · [TheHive-style hunt report](incident-report.md) · [MITRE ATT&CK mapping](mitre-attack/README.md) · [Mitigations and incident response](mitigations-and-incident-response.md) · [Seven-step incident response](incident-response/README.md) · [Troubleshooting, errors and fixes](troubleshooting/README.md) · [All KQL files](queries/README.md) · [Sanitized screenshots](screenshots/README.md)

> **Scope:** Defensive, read-only training in an authorized Microsoft tenant. No production incident or attribution was confirmed. Private accounts, addresses, IDs, workspace names, and detailed timestamps are masked in screenshots; example queries use a fictitious account.

## Threat overview and hypothesis

Okta identifies O-UNC-103 as an active, likely PRC-aligned cluster that uses AI-assisted tools such as ARTEX. Its targeting included US federal regulators, semiconductor organizations and media. Microsoft 365 was among the applications accessed in observed intrusions. The cluster is not conclusively attributed to an established APT group. See [Okta's December 17 report](https://www.okta.com/en-in/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/) and [December 21 advisory](https://sec.okta.com/articles/state-aligned-artex-operator-targets-chipmakers-media/).

**Hypothesis:** An unauthorized actor may have used compromised user or application credentials to access sensitive Microsoft cloud resources.

**Objective:** Find evidence of unauthorized access, persistence or data access before deciding whether incident response is needed. This is a behavior-based hunt; the restricted campaign-specific IOC list was not obtained or searched.

## Tools and setup

| Tool | Plain-language purpose |
| --- | --- |
| [Microsoft Entra ID](https://entra.microsoft.com/) | Shows who or what authenticated and the result. |
| [Microsoft Defender](https://security.microsoft.com/) / Microsoft Sentinel | Searches and compares activity logs using KQL (Kusto Query Language). |
| VirusTotal | Checks public reputation and network ownership of an authorized indicator. |
| TheHive or approved equivalent | Tracks findings, evidence, decisions and action owners. |

Use an existing authorized Sentinel workspace with Entra logs already connected to Defender. In Defender, go to **Investigation & response → Hunting → Advanced hunting**, select the connected workspace, paste one query and select **Run query**. Microsoft's [transition guide](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender) describes the move to Defender by March 31, 2027; [advanced hunting with Sentinel data](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender) explains workspace access. If a workspace or table is missing, contact the owner; do not create paid resources or change production settings during this lab.

Replace `analyst@example.invalid` with an approved account you are investigating. Use **Set in query** or an equal/broader UI time filter. The portal checks used a seven-day lookback; KQL used a rolling 14-day period during the December 22 HST session. For reproducibility in a real case, record fixed UTC start and end timestamps and log coverage. No exact fixed query window was exported for this walkthrough.

## Hypothesis decision diagram

![Proactive threat hunt decision flow](diagrams/proactive-threat-hunt-decision.png)

## Step 1 – Verify sign-in log availability

Open Entra → **Monitoring & health → Sign-in logs**. Select **Last 7 days**; verify rows and fields are populated. In Defender, run the quick coverage check.

**Query 01:** [`01_verify_sign_in_logs.kql`](queries/01_verify_sign_in_logs.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| take 10
```

**In plain language:** Verify that sign-in records are available. `take 10` shows up to ten sample rows.

**As observed:** Interactive sign-in records were visible. A populated table alone does not establish full coverage.

<details>
<summary>View sanitized screenshot</summary>

![Figure 01 — sign in date range](screenshots/01_sign_in_date_range.png)

</details>

## Step 2 – Review successful sign-ins

Set the Entra interactive sign-in **Status** filter to **Success**. Review applications, user accounts and locations. The KQL equivalent is:

**Query 02:** [`02_successful_sign_ins.kql`](queries/02_successful_sign_ins.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName
```

**In plain language:** Show successful logins and their source networks, accounts and applications.

**As observed:** Successful events appeared. Compare timestamps, IP addresses and devices with known authorized activity.

<details>
<summary>View sanitized screenshot</summary>

![Figure 02 — successful sign ins](screenshots/02_successful_sign_ins.png)

</details>

## Step 3 – Review failed or interrupted sign-ins

Change **Status** to **Failure**; open an event and check its authentication details and error code.

**Query 03:** [`03_failed_sign_ins.kql`](queries/03_failed_sign_ins.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| where ResultType != "0"
| summarize count() by UserPrincipalName, IPAddress, ResultType
```

**In plain language:** Count unsuccessful or interrupted sign-ins by account, IP and result code. Review the failure reason rather than treating every failure as an attack.

**As observed:** Failed sign-ins were present. One detailed record showed a correct password, MFA not completed, Conditional Access failure and error 50074. That record did not show a completed sign-in. [Microsoft sign-in error-code reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes).

<details>
<summary>View sanitized screenshot</summary>

![Figure 03 — failed sign ins](screenshots/03_failed_sign_ins.png)

</details>

## Step 4 – Review application (service principal) sign-ins

Clear the status filter and select **Service principal sign-ins** in Entra. Review application identities, source IPs and result codes. The optional KQL equivalent is:

**Query 04:** [`04_service_principal_sign_ins.kql`](queries/04_service_principal_sign_ins.kql)

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(7d)
| summarize count() by ServicePrincipalName, IPAddress, ResultType
```

**In plain language:** Summarize application identity sign-ins and outcomes. A service principal is an identity used by an application.

**As observed:** No results in the seven-day service principal portal view. This does not prove absence of application activity.

<details>
<summary>View sanitized screenshot</summary>

![Figure 04 — service principal no results](screenshots/04_service_principal_no_results.png)

</details>

## Step 5 – Build an account timeline and group sign-ins

In Advanced hunting, first filter the approved account to review its timeline. Then group the same account's sign-ins by IP and outcome.

**Query 05:** [`05_user_sign_in_timeline.kql`](queries/05_user_sign_in_timeline.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "analyst@example.invalid"
| project CreatedDateTime, IPAddress, AppDisplayName, ResultType
| order by CreatedDateTime desc
```

**In plain language:** Show when the selected account signed in, from where, which application was involved and the outcome. Newest events appear first.

**Query 06:** [`06_sign_in_result_counts.kql`](queries/06_sign_in_result_counts.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "analyst@example.invalid"
| summarize Count=count() by IPAddress, ResultType
```

**In plain language:** Group sign-ins by source IP and outcome. A count is the number of log records per combination, not a count of attackers.

If the account filter returns nothing, verify the spelling, time range and workspace. The account-discovery troubleshooting query is [Query 14](queries/14_discover_accounts.kql); it lists accounts represented in the available records.

**As observed:** Six grouped rows: 44 successful records and four nonzero-result records (one 50074 and three 50140). Codes describe authentication outcomes, not attacker identity or proof of access. One Defender IP panel displayed a medium alert in one case; its contents were not reviewed.

<details>
<summary>View sanitized screenshots</summary>

![Figure 05 — sign in timeline ip context](screenshots/05_sign_in_timeline_ip_context.png)

![Figure 06 — sign in result counts](screenshots/06_sign_in_result_counts.png)

</details>

## Step 6 – Validate source IPs

For each candidate, inspect local sign-in context and approved intelligence. VirusTotal showed no vendor detection for the two reviewed IPv4 addresses. One source was the analyst's known ISP; the other was explained by authorized remote desktop activity. A network owner or zero detection count does not prove an individual event was authorized. Additional IPv6 records and the medium alert still require review. Do not submit internal or sensitive data to public tools without permission.

<details>
<summary>View sanitized screenshots</summary>

![Figure 07 — ip reputation check a](screenshots/07_ip_reputation_check_a.png)

![Figure 12 — ip reputation check b](screenshots/12_ip_reputation_check_b.png)

</details>

## Step 7 – Review account changes and initiating identities

Search the directory audit logs, then inspect the administrator or application responsible. Keep raw details private.

**Query 07:** [`07_audit_activity.kql`](queries/07_audit_activity.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "analyst@example.invalid"
| project TimeGenerated, ActivityDisplayName, Result
```

**In plain language:** Show account-related administrative changes and whether each change succeeded.

**Query 08:** [`08_audit_change_details.kql`](queries/08_audit_change_details.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "analyst@example.invalid"
| project TimeGenerated, ActivityDisplayName, InitiatedBy, TargetResources
```

**In plain language:** Identify the initiating identity and inspect changed properties within the approved environment. Do not publish raw event contents.

**Query 09:** [`09_audit_initiating_actor.kql`](queries/09_audit_initiating_actor.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "analyst@example.invalid"
| extend Actor = coalesce(
    tostring(InitiatedBy.user.userPrincipalName),
    tostring(InitiatedBy.app.displayName))
| project TimeGenerated, ActivityDisplayName, Actor, Result
```

**In plain language:** Show who or what initiated each change. `coalesce` selects the first available username or application name.

**As observed:** 16 matching audit records; displayed activities included successful user updates and licensing changes. Expanded examples named built-in authentication and licensing services. This is consistent with routine administration but specific changes still require owner/context validation.

<details>
<summary>View sanitized screenshots</summary>

![Figure 08 — audit activity](screenshots/08_audit_activity.png)

![Figure 09 — audit initiating actor](screenshots/09_audit_initiating_actor.png)

</details>

## Step 8 – Review Microsoft 365 activity and verify coverage

Search the account's activity; then count all records to distinguish a negative account search from missing data.

**Query 10:** [`10_office_activity.kql`](queries/10_office_activity.kql)

```kusto
OfficeActivity
| where TimeGenerated >= ago(14d)
| where UserId =~ "analyst@example.invalid"
| project TimeGenerated, Operation, ClientIP, ResultStatus
```

**In plain language:** Look for Microsoft 365 activities linked to the selected account, including mailbox or file operations if collected.

**Query 11:** [`11_office_activity_coverage.kql`](queries/11_office_activity_coverage.kql)

```kusto
OfficeActivity
| where TimeGenerated >= ago(14d)
| summarize count()
```

**In plain language:** Count all available Microsoft 365 audit records in the selected period. Zero means no records returned, not proof of no activity.

**As observed:** Both searches found no records; the coverage check returned 0. Mailbox and file access could not be assessed from this source.

<details>
<summary>View sanitized screenshots</summary>

![Figure 10 — office activity no results](screenshots/10_office_activity_no_results.png)

![Figure 11 — office activity coverage](screenshots/11_office_activity_coverage.png)

</details>

## Step 9 – Review background authentication

**Query 12:** [`12_noninteractive_sign_ins.kql`](queries/12_noninteractive_sign_ins.kql)

```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "analyst@example.invalid"
| summarize Count=count() by IPAddress, ResultType
```

**In plain language:** Group background authentication events by IP and outcome. Background sign-ins can occur without someone manually signing in.

**As observed:** 12 grouped rows, totaling 1,500 successful and 25 nonzero-result records. Repeated background authentication can be normal. Confirm the origin and behavior using device and session context, including IPv6 values.

<details>
<summary>View sanitized screenshot</summary>

![Figure 13 — noninteractive sign ins](screenshots/13_noninteractive_sign_ins.png)

</details>

## Step 10 – Check Microsoft Graph activity coverage

**Query 13:** [`13_graph_activity_coverage.kql`](queries/13_graph_activity_coverage.kql)

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(14d)
| summarize count()
```

**In plain language:** Count Microsoft Graph API activity records. Microsoft Graph allows approved applications to interact with Microsoft cloud services.

**As observed:** The count was 0. Direct cloud API access cannot be assessed from this table in the reviewed period.

<details>
<summary>View sanitized screenshot</summary>

![Figure 14 — graph activity coverage](screenshots/14_graph_activity_coverage.png)

</details>

## Step 11 – Determine the result and respond

| Result | Analyst action |
| --- | --- |
| **TRUE / Supported** | Confirm unauthorized activity, preserve evidence, escalate to the authorized incident lead, contain safely, remove unauthorized access, recover and review. |
| **FALSE / Not supported in scope** | Document legitimate explanations and the covered sources; maintain monitoring, improve detections and schedule a re-hunt. |
| **INCONCLUSIVE** | Document missing or conflicting evidence, keep suspicious items open, request additional evidence and repeat the hunt. Escalate credible risk without waiting for attribution. |

See the [mitigations and incident-response guide](mitigations-and-incident-response.md) for preventive controls and actions for each verdict. If supported, use the seven-stage response process: **preparation → detection and reporting → triage and analysis → containment → eradication and remediation → recovery and validation → post-incident lessons learned** ([full seven-step process](incident-response/README.md)). Follow the tenant owner's incident plan and [CISA federal response playbook](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) where applicable. Do not change credentials, disable accounts or remove apps without authority.

**Lab disposition:** No confirmed unauthorized access or O-UNC-103 activity in the reviewed records. Hypothesis not supported by the available evidence; broader assessment **inconclusive** because resource audit coverage was missing and unresolved alert/IPv6 items were not investigated.

## Step 12 – Document and hand off

Record the hypothesis, time range, logs searched, queries, evidence, observed outcome, confidence, limitations and follow-up owners. See the [TheHive-style report](incident-report.md), [MITRE ATT&CK techniques considered](mitre-attack/README.md), and [evidence index](screenshots/README.md).

**Interview explanation:** “I used Entra ID and Defender Advanced Hunting to investigate authentication patterns, validate IP context and review administrative changes. I distinguished unsuccessful MFA attempts from successful access and documented missing cloud audit coverage. No compromise was confirmed; I kept unresolved findings open instead of issuing an all-clear.”

## Technical references

- [Entra sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins) · [Sign-in table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Service principal sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AADServicePrincipalSignInLogs) · [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Noninteractive user sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs) · [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity) · [Graph activity logs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs)
