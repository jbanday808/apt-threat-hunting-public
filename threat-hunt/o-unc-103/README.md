# O-UNC-103: Proactive identity threat hunt

**Author:** James Banday | **Hunt date:** December 22, 2026 HST (December 23 UTC) | **Case:** PH-20261222-01

[Threat-hunt index](../README.md) · [TheHive-style hunt report](incident-response/incident-report.md) · [MITRE ATT&CK mapping](mitre-attack/README.md) · [Mitigations](mitigations/README.md) · [Incident response actions](incident-response/incident-response.md) · [Seven-step incident response](incident-response/README.md) · [Troubleshooting, errors and fixes](troubleshooting/README.md) · [All KQL files](queries/README.md) · [Sanitized screenshots](screenshots/README.md)

> **Scope:** Defensive, read-only threat hunting using a real, authorized Microsoft Entra ID account and actual security logs. No production incident or attribution was confirmed. Account identifiers, network addresses, IDs, workspace names and detailed timestamps are masked in public evidence; the real account address is omitted from the published query templates.

## Proactive threat hunt overview

A proactive threat hunt is a planned investigation to find suspicious activity before waiting for a security alert. Analysts develop a hypothesis using threat intelligence, search available security logs, validate the evidence, and document findings and recommended actions.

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

Replace `REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN` with an approved account you are investigating. Use **Set in query** or an equal/broader UI time filter. The portal checks used a seven-day lookback; KQL used a rolling 14-day period during the December 22 HST session. For reproducibility in a real case, record fixed UTC start and end timestamps and log coverage. No exact fixed query window was exported for this walkthrough.

**KQL basics:** `|` passes records to the next instruction, `where` filters records, `project` selects columns, `summarize` counts or groups records, and `order by` sorts the results.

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

**What the query does:** Verifies that sign-in records are available. `take 10` shows up to ten sample rows.

**As observed:** Interactive sign-in records were visible. A populated table alone does not establish full coverage.

**Figure 01.** The seven-day date range is selected in Entra. Sign-in records are available; sensitive values are hidden.

![Entra sign-in date range set to seven days](screenshots/01_sign_in_date_range.png)

## Step 2 – Review successful sign-ins

Set the Entra interactive sign-in **Status** filter to **Success**. Review applications, user accounts and locations. The KQL equivalent is:

**Query 02 (KQL equivalent of portal check):** [`02_successful_sign_ins.kql`](queries/02_successful_sign_ins.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName
```

**What the query does:** Shows successful logins and their source networks, accounts and applications.

**As observed:** Successful events appeared. Compare timestamps, IP addresses and devices with known authorized activity.

**Figure 02.** Successful interactive sign-ins are displayed. The screenshot shows the application and result, not proof that every event was legitimate.

![Entra successful interactive sign-in results](screenshots/02_successful_sign_ins.png)

## Step 3 – Review failed or interrupted sign-ins

Change **Status** to **Failure**; open an event and check its authentication details and error code.

**Query 03 (KQL equivalent of portal check):** [`03_failed_sign_ins.kql`](queries/03_failed_sign_ins.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| where ResultType != "0"
| summarize count() by UserPrincipalName, IPAddress, ResultType
```

**What the query does:** Counts unsuccessful or interrupted sign-ins by account, IP and result code. Review the failure reason rather than treating every failure as an attack.

**As observed:** Failed sign-ins were present. One detailed record showed a correct password, MFA not completed, Conditional Access failure and error 50074. That record did not show a completed sign-in. [Microsoft sign-in error-code reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes).

**Figure 03.** Failed interactive sign-ins are displayed. Review the failure reason before deciding whether a failed event is suspicious.

![Entra failed interactive sign-in results](screenshots/03_failed_sign_ins.png)

## Step 4 – Review application (service principal) sign-ins

Clear the status filter and select **Service principal sign-ins** in Entra. Review application identities, source IPs and result codes. The optional KQL equivalent is:

**Query 04 (optional KQL equivalent):** [`04_service_principal_sign_ins.kql`](queries/04_service_principal_sign_ins.kql)

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(7d)
| summarize count() by ServicePrincipalName, IPAddress, ResultType
```

**What the query does:** Summarizes application identity sign-ins and outcomes. A service principal is an identity used by an application.

**As observed:** No results in the seven-day service principal portal view. This does not prove absence of application activity.

**Figure 04.** The seven-day service principal view returned no results. Application activity cannot be ruled out from an empty view.

![Entra service principal sign-ins showing no results](screenshots/04_service_principal_no_results.png)

## Step 5 – Build an account timeline and group sign-ins

In Advanced hunting, first filter the approved account to review its timeline. Then group the same account's sign-ins by IP and outcome.

**Query 05:** [`05_user_sign_in_timeline.kql`](queries/05_user_sign_in_timeline.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project CreatedDateTime, IPAddress, AppDisplayName, ResultType
| order by CreatedDateTime desc
```

**What the query does:** Shows when the selected account signed in, from where, which application was involved and the outcome. Newest events appear first.

**Figure 05.** The account timeline and IP context in Advanced Hunting. One medium alert was visible, but its details were not reviewed.

![Defender account timeline and redacted IP context](screenshots/05_sign_in_timeline_ip_context.png)

**Query 06:** [`06_sign_in_result_counts.kql`](queries/06_sign_in_result_counts.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| summarize Count=count() by IPAddress, ResultType
```

**What the query does:** Groups sign-ins by source IP and outcome. A count is the number of log records per combination, not a count of attackers.

**Figure 06.** The grouped sign-in query returned six rows: 44 successful records and four other authentication outcomes.

![Grouped sign-in results by source IP and code](screenshots/06_sign_in_result_counts.png)

The four nonzero records were one 50074 and three 50140 results. Codes describe authentication outcomes, not attacker identity or proof of access.

If the account filter returns nothing, verify the spelling, time range and workspace. Run the optional troubleshooting query below.

**Query 14:** [`14_discover_accounts.kql`](queries/14_discover_accounts.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| summarize count() by UserPrincipalName
```

**What the query does:** Lists the accounts with available sign-in records and counts the records for each account.

## Step 6 – Validate source IPs

For each candidate, inspect local sign-in context and approved intelligence. VirusTotal showed no vendor detection for the two reviewed IPv4 addresses. One source was the analyst's known ISP; the other was explained by authorized remote desktop activity. A network owner or zero detection count does not prove an individual event was authorized. Additional IPv6 records and the medium alert still require review. Do not submit internal or sensitive data to public tools without permission.

**Figure 07.** VirusTotal showed zero vendor detections for the first reviewed IPv4 address. An approved remote-desktop session explained the network context.

![Sanitized first IPv4 reputation check](screenshots/07_ip_reputation_check_a.png)

The second source was checked again during Step 9 (Figure 12).

## Step 7 – Review account changes and initiating identities

Search the directory audit logs, then inspect the administrator or application responsible. Keep raw details private.

**Query 07:** [`07_audit_activity.kql`](queries/07_audit_activity.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project TimeGenerated, ActivityDisplayName, Result
```

**What the query does:** Shows account-related administrative changes and whether each change succeeded.

**Figure 08.** The directory audit query returned 16 matching records, including successful user and license updates.

![Directory audit activity query results](screenshots/08_audit_activity.png)

For a closer review of an individual update, use the optional details query.

**Query 08 (optional detailed review):** [`08_audit_change_details.kql`](queries/08_audit_change_details.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project TimeGenerated, ActivityDisplayName, InitiatedBy, TargetResources
```

**What the query does:** Identifies the initiating identity and inspect changed properties within the approved environment. Do not publish raw event contents.

**Query 09:** [`09_audit_initiating_actor.kql`](queries/09_audit_initiating_actor.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| extend Actor = coalesce(
    tostring(InitiatedBy.user.userPrincipalName),
    tostring(InitiatedBy.app.displayName))
| project TimeGenerated, ActivityDisplayName, Actor, Result
```

**What the query does:** Shows who or what initiated each change. `coalesce` selects the first available username or application name.

**As observed:** 16 matching audit records; displayed activities included successful user updates and licensing changes. Expanded examples named built-in authentication and licensing services. This is consistent with routine administration but specific changes still require owner/context validation.

**Figure 09.** The initiating-actor query shows examples of Microsoft authentication and licensing services. Specific changes still require validation.

![Initiating identity in the audit results](screenshots/09_audit_initiating_actor.png)

## Step 8 – Review Microsoft 365 activity and verify coverage

Search the account's activity; then count all records to distinguish a negative account search from missing data.

**Query 10:** [`10_office_activity.kql`](queries/10_office_activity.kql)

```kusto
OfficeActivity
| where TimeGenerated >= ago(14d)
| where UserId =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project TimeGenerated, Operation, ClientIP, ResultStatus
```

**What the query does:** Looks for Microsoft 365 activities linked to the selected account, including mailbox or file operations if collected.

**Figure 10.** The account-specific Microsoft 365 activity search returned no matching records.

![Microsoft 365 account activity search with no results](screenshots/10_office_activity_no_results.png)

**Query 11:** [`11_office_activity_coverage.kql`](queries/11_office_activity_coverage.kql)

```kusto
OfficeActivity
| where TimeGenerated >= ago(14d)
| summarize count()
```

**What the query does:** Counts all available Microsoft 365 audit records in the selected period. Zero means no records returned, not proof of no activity.

**As observed:** Both searches found no records; the coverage check returned 0. Mailbox and file access could not be assessed from this source.

**Figure 11.** The Microsoft 365 coverage query returned zero records. The source cannot support a mailbox or file-access conclusion.

![Microsoft 365 coverage count of zero](screenshots/11_office_activity_coverage.png)

## Step 9 – Review background authentication

Before reviewing background authentication, the analyst checked the second IP address against the known network context.


**Figure 12.** The second IPv4 reputation check showed zero vendor detections; the analyst recognized the internet provider.

![Sanitized second IPv4 reputation check](screenshots/12_ip_reputation_check_b.png)

**Query 12:** [`12_noninteractive_sign_ins.kql`](queries/12_noninteractive_sign_ins.kql)

```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| summarize Count=count() by IPAddress, ResultType
```

**What the query does:** Groups background authentication events by IP and outcome. Background sign-ins can occur without someone manually signing in.

**As observed:** 12 grouped rows, totaling 1,500 successful and 25 nonzero-result records. Repeated background authentication can be normal. Confirm the origin and behavior using device and session context, including IPv6 values.

**Figure 13.** The noninteractive sign-in query returned 12 groups, containing 1,500 successful and 25 nonzero-result records.

![Grouped background sign-in results](screenshots/13_noninteractive_sign_ins.png)

## Step 10 – Check Microsoft Graph activity coverage

**Query 13:** [`13_graph_activity_coverage.kql`](queries/13_graph_activity_coverage.kql)

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(14d)
| summarize count()
```

**What the query does:** Counts Microsoft Graph API activity records. Microsoft Graph allows approved applications to interact with Microsoft cloud services.

**As observed:** The count was 0. Direct cloud API access cannot be assessed from this table in the reviewed period.

**Figure 14.** The Microsoft Graph coverage check returned zero records. Direct cloud API access cannot be assessed from this table.

![Microsoft Graph coverage count of zero](screenshots/14_graph_activity_coverage.png)

## Step 11 – Determine the result and respond

| Result | Analyst action |
| --- | --- |
| **TRUE / Supported** | Confirm unauthorized activity, preserve evidence, escalate to the authorized incident lead, contain safely, remove unauthorized access, recover and review. |
| **FALSE / Not supported in scope** | Document legitimate explanations and the covered sources; maintain monitoring, improve detections and schedule a re-hunt. |
| **INCONCLUSIVE** | Document missing or conflicting evidence, keep suspicious items open, request additional evidence and repeat the hunt. Escalate credible risk without waiting for attribution. |

See the [mitigations guide](mitigations/README.md) for preventive controls and [incident response actions](incident-response/incident-response.md) for each verdict. If supported, use the seven-stage response process: **preparation → detection and reporting → triage and analysis → containment → eradication and remediation → recovery and validation → post-incident lessons learned** ([full seven-step process](incident-response/README.md)). Follow the tenant owner's incident plan and [CISA federal response playbook](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) where applicable. Do not change credentials, disable accounts or remove apps without authority.

**Lab disposition:** No confirmed unauthorized access or O-UNC-103 activity in the reviewed records. Hypothesis not supported by the available evidence; broader assessment **inconclusive** because resource audit coverage was missing and unresolved alert/IPv6 items were not investigated.

## Step 12 – Document and hand off

Record the hypothesis, time range, logs searched, queries, evidence, observed outcome, confidence, limitations and follow-up owners. See the [TheHive-style report](incident-response/incident-report.md), [MITRE ATT&CK techniques considered](mitre-attack/README.md), and [evidence index](screenshots/README.md).

**Interview explanation:** “I used Entra ID and Defender Advanced Hunting to investigate authentication patterns, validate IP context and review administrative changes. I distinguished unsuccessful MFA attempts from successful access and documented missing cloud audit coverage. No compromise was confirmed; I kept unresolved findings open instead of issuing an all-clear.”

## Technical references

- [Entra sign-ins](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins) · [Sign-in table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Service principal sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AADServicePrincipalSignInLogs) · [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Noninteractive user sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs) · [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity) · [Graph activity logs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs)
