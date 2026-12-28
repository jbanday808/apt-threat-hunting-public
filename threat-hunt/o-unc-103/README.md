# O-UNC-103: Proactive identity threat hunt

**Author:** James Banday | **Hunt date:** December 22, 2026 HST (December 23 UTC) | **Case:** PH-20261222-01

[Threat-hunt index](../README.md) · [TheHive-style hunt report](../../incident-response/o-unc-103/incident-report.md) · [MITRE ATT&CK mapping](mitre-attack/README.md) · [Mitigations](../../incident-response/o-unc-103/mitigations/README.md) · [Incident response actions](../../incident-response/o-unc-103/incident-response.md) · [Seven-step incident response](../../incident-response/o-unc-103/README.md) · [Troubleshooting, errors and fixes](../../troubleshooting/threat-hunt/o-unc-103/README.md) · [All KQL files](../../detection-engineering/o-unc-103/queries/README.md) · [Sanitized screenshots](screenshots/README.md)

> **Scope:** A read-only practice investigation using a real, authorized Microsoft Entra ID account and actual security logs. No production incident or attribution was confirmed. Private details are masked in public screenshots; account placeholders are used in published KQL.

**What is Microsoft Entra ID?** Microsoft Entra ID manages access to Microsoft cloud applications and records sign-in activity. For example, an analyst can review whether a user sign-in succeeded or required additional verification. A sign-in record alone does not establish who was behind it.

**What is KQL?** KQL (Kusto Query Language) is used to search and summarize data in Microsoft security tools. For example, an analyst can filter sign-in records to a particular time period and count them. A query only finds information present in the records being searched.

## What is proactive threat hunting?

Proactive threat hunting is the process of actively searching security records for signs of a potential threat instead of waiting for an alert. For example, an analyst may review unusual account sign-ins to determine whether someone accessed an account without permission. The analyst checks the evidence, documents what was found and recommends the next action.

## Threat overview and hypothesis

Okta reported that O-UNC-103 is an active, likely China-aligned threat cluster using AI-assisted tools such as ARTEX. The reported targets included US federal regulators, semiconductor organizations and media; Microsoft 365 was among the applications accessed. The cluster has not been conclusively attributed to a specific established APT group. [Okta: December 17, 2026 report](https://www.okta.com/en-in/blog/threat-intelligence/state-aligned-artex-operator-targets-chipmakers-and-newsmakers/) · [December 21 advisory](https://sec.okta.com/articles/state-aligned-artex-operator-targets-chipmakers-media/).

**Hypothesis:** An unauthorized actor may have used compromised user or application credentials to access sensitive Microsoft cloud resources.

**Goal:** Find and validate signs of unauthorized access, persistence or sensitive resource access. This is a behavior-based hunt; the restricted campaign IOC list was not obtained or searched.

## Before you begin

| Tool | What it does | How it supported this hunt |
|---|---|---|
| [Microsoft Entra ID](https://entra.microsoft.com/) | Manages cloud identities and access. | Reviewed authorized user and application sign-ins and directory changes. |
| [Microsoft Defender](https://security.microsoft.com/) and connected Sentinel workspace | Search available identity and security logs. | Used KQL to review scoped activity and check logging coverage. |
| VirusTotal or approved IP intelligence | Provides network ownership and reputation context. | Reviewed selected IP addresses; reputation alone did not establish unauthorized access. |
| TheHive-style report or approved case template | Organizes findings and follow-up actions. | Recorded evidence, limitations and next steps; no live TheHive deployment was established. |

1. Obtain authorization to review the selected tenant and account. Use existing read-only access to Entra logs and the connected Sentinel workspace. Do not create resources, change logging or modify production settings without approval.
2. In **Entra ID → Monitoring & health → Sign-in logs**, select the correct tenant and **Last 7 days**.
3. In **Defender → Investigation & response → Hunting → Advanced hunting**, select the workspace receiving Entra logs. For the Azure alternative, use **Log Analytics workspaces → your workspace → Logs**. [Access Entra logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-access-activity-logs) · [Defender/Sentinel integration](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender).
4. Choose the account (user principal name or UPN) to investigate. Replace `REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN` in each account-specific query. Keep the quotation marks.
5. Run queries one at a time: paste the code in the editor, select **Set in query** or a wide enough time filter, and click **Run query**. Record the result and save relevant evidence securely.

**Time range:** Portal checks use seven days; most account-specific queries use 14 days. The original hunt was performed December 22 HST / December 23 UTC. Counts will differ in another tenant or on a different date. Record your actual UTC start/end times, workspace, account and log coverage. Exact fixed query boundaries were not exported for the original session.

**If a query fails or returns nothing:** Check the selected workspace, account filter, time range and table coverage. Use the [troubleshooting guide](../../troubleshooting/threat-hunt/o-unc-103/README.md). Never interpret missing logs as proof that a threat is absent.

**KQL basics:** `|` passes records to the next instruction; `where` filters; `project` selects columns; `summarize` counts or groups; `order by` sorts. Each [KQL file](../../detection-engineering/o-unc-103/queries/README.md) includes numbered line-by-line explanations.

## How to use the supporting sections

1. Follow Steps 1–10 below; use the [KQL reference](../../detection-engineering/o-unc-103/queries/README.md) and [troubleshooting guide](../../troubleshooting/threat-hunt/o-unc-103/README.md) as needed.
2. Compare your results with the [redacted evidence index](screenshots/README.md) and [MITRE ATT&CK mapping](mitre-attack/README.md).
3. At Step 11, use [mitigations](../../incident-response/o-unc-103/mitigations/README.md) or the [incident response workflow](../../incident-response/o-unc-103/README.md) as appropriate.
4. At Step 12, use the [TheHive-style report](../../incident-response/o-unc-103/incident-report.md) as the handoff example.

## Hypothesis decision diagram

![Proactive threat hunt decision flow](diagrams/proactive-threat-hunt-decision.png)

## Step 1 – Verify sign-in log availability

1. In Entra **Sign-in logs**, open the date filter and select **Last 7 days**.
2. Confirm whether rows appear.
3. In Advanced Hunting, run Query 01 to verify the connected workspace receives sign-in records.

**Query 01 – Verify coverage:** [`01_verify_sign_in_logs.kql`](../../detection-engineering/o-unc-103/queries/01_verify_sign_in_logs.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| take 10
```

Shows up to ten recent sign-in records. If none appear, verify log collection before drawing conclusions.

**Figure 01.** The seven-day date filter was selected and sign-in records were visible in Entra.

![Entra sign-in date range set to seven days](screenshots/01_sign_in_date_range.png)

**Record:** Time range, source, whether records are available, and any coverage gap.

## Step 2 – Review successful sign-ins

1. In Entra, select **Add filters → Status → Success → Apply**.
2. Open unfamiliar successful events and review their time, account, source network, application, and device/location details.
3. Use the KQL equivalent below if desired.

**Query 02 – Successful sign-ins (portal equivalent):** [`02_successful_sign_ins.kql`](../../detection-engineering/o-unc-103/queries/02_successful_sign_ins.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| where ResultType == "0"
| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName
```

Shows successful authentications. Code 0 means success; compare candidates with known activity.

**Figure 02.** Successful interactive sign-ins were visible. This establishes authentication activity, not authorization for every event.

![Entra successful interactive sign-in results](screenshots/02_successful_sign_ins.png)


## Step 3 – Review failed or interrupted sign-ins

1. Change the Entra **Status** filter to **Failure**.
2. Open a failed event and review **Failure reason**, authentication details and Conditional Access.
3. Record unusual source addresses or repeated failures; do not assume a failed login is malicious.

**Query 03 – Failed sign-ins (portal equivalent):** [`03_failed_sign_ins.kql`](../../detection-engineering/o-unc-103/queries/03_failed_sign_ins.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(7d)
| where ResultType != "0"
| summarize count() by UserPrincipalName, IPAddress, ResultType
```

Counts unsuccessful or interrupted sign-ins by account, IP address and result code.

**Figure 03.** Failed sign-ins were visible. A detailed record showed a correct password, an incomplete MFA challenge and error 50074; sign-in was not completed.

![Entra failed interactive sign-in results](screenshots/03_failed_sign_ins.png)

Use the [Microsoft error-code reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes) to interpret unfamiliar codes.

## Step 4 – Review application sign-ins

1. Clear the Status filter.
2. Select **Service principal sign-ins** (application identities), then keep **Last 7 days**.
3. Check application names, source IP addresses and results against the owner’s expected activity. Optionally run Query 04.

**Query 04 – Application sign-ins (optional KQL equivalent):** [`04_service_principal_sign_ins.kql`](../../detection-engineering/o-unc-103/queries/04_service_principal_sign_ins.kql)

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(7d)
| summarize count() by ServicePrincipalName, IPAddress, ResultType
```

Counts how often an application identity signed in and the result.

**Figure 04.** The service principal view returned no rows in the selected period. This does not establish that application activity never occurred.

![Entra service principal sign-ins showing no results](screenshots/04_service_principal_no_results.png)


## Step 5 – Build a timeline for the selected account

Run Query 05, then Query 06. Replace the account placeholder in both.

**Query 05 – Account timeline:** [`05_user_sign_in_timeline.kql`](../../detection-engineering/o-unc-103/queries/05_user_sign_in_timeline.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project CreatedDateTime, IPAddress, AppDisplayName, ResultType
| order by CreatedDateTime desc
```

Lists event time, source IP, application and authentication result, newest first. Review unfamiliar locations and events.

**Figure 05.** The Defender timeline and IP context were reviewed. A medium alert was visible, but its details were not assessed.

![Defender account timeline and redacted IP context](screenshots/05_sign_in_timeline_ip_context.png)

**Query 06 – Group sign-in outcomes:** [`06_sign_in_result_counts.kql`](../../detection-engineering/o-unc-103/queries/06_sign_in_result_counts.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| summarize Count=count() by IPAddress, ResultType
```

Counts each combination of source IP and result code. Look for unfamiliar sources associated with successful or repeated incomplete sign-ins.

**Figure 06.** The original hunt returned six groups: 44 success records and four nonzero results (one 50074 and three 50140). Counts are log records, not attackers.

![Grouped sign-in results by source IP and code](screenshots/06_sign_in_result_counts.png)

If the account query returns nothing, run Query 14 and verify that the chosen account appears.

**Query 14 – Discover accounts (optional troubleshooting):** [`14_discover_accounts.kql`](../../detection-engineering/o-unc-103/queries/14_discover_accounts.kql)

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| summarize count() by UserPrincipalName
```

Lists accounts represented in the available sign-in records. Correct the account filter or investigate missing coverage.

**Record:** Suspicious event times, IPs, result codes and any unresolved alerts. Keep actual account and network identifiers private.

## Step 6 – Validate candidate source IPs

1. In Defender, select an IP from the timeline to view its entity details and related alerts.
2. Compare the sign-in with the account owner's approved device, network, VPN or remote desktop activity.
3. Check public IP reputation only if your organization authorizes that lookup.
4. Document the reputation result and owner explanation separately.

**Figure 07.** The first reviewed IPv4 address had zero VirusTotal vendor detections; the analyst explained the source as authorized remote desktop activity.

![Sanitized first IPv4 reputation check](screenshots/07_ip_reputation_check_a.png)

A second source was checked again in Step 9. Zero detections or familiar network ownership alone does not prove that a login was authorized. Investigate additional IPv6 addresses and the unreviewed medium alert.

## Step 7 – Review directory changes

Run Query 07 in Defender Advanced Hunting to see account changes and the result.

**Query 07 – Directory audit activity:** [`07_audit_activity.kql`](../../detection-engineering/o-unc-103/queries/07_audit_activity.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project TimeGenerated, ActivityDisplayName, Result
```

Displays account-related changes such as user updates and whether the changes succeeded.

**Figure 08.** The original query returned 16 matching audit records, including user updates and license changes.

![Directory audit activity query results](screenshots/08_audit_activity.png)

For a closer review of any update, use the optional details query. Expand `TargetResources` to inspect changed properties and `InitiatedBy` to identify the actor.

**Query 08 – Change details (optional):** [`08_audit_change_details.kql`](../../detection-engineering/o-unc-103/queries/08_audit_change_details.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project TimeGenerated, ActivityDisplayName, InitiatedBy, TargetResources
```

Shows who initiated the change and which resource or properties were affected. Keep raw details private.

**Query 09 – Identify the actor:** [`09_audit_initiating_actor.kql`](../../detection-engineering/o-unc-103/queries/09_audit_initiating_actor.kql)

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| extend Actor = coalesce(
    tostring(InitiatedBy.user.userPrincipalName),
    tostring(InitiatedBy.app.displayName))
| project TimeGenerated, ActivityDisplayName, Actor, Result
```

Displays the user or application responsible for a change, using the first available name.

**Figure 09.** Examples showed Microsoft authentication and licensing services, consistent with routine administration. Individual modified properties and authorization still need validation.

![Initiating identity in the audit results](screenshots/09_audit_initiating_actor.png)

Confirm changes against approved administration or change records. Escalate unexplained credential, MFA or permission changes.

## Step 8 – Check Microsoft 365 activity and coverage

Run Query 10 for the account, then Query 11 to verify whether the workspace received any Microsoft 365 records during the period.

**Query 10 – Account activity:** [`10_office_activity.kql`](../../detection-engineering/o-unc-103/queries/10_office_activity.kql)

```kusto
OfficeActivity
| where TimeGenerated >= ago(14d)
| where UserId =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project TimeGenerated, Operation, ClientIP, ResultStatus
```

Shows activity linked to the account, such as mailbox or file operations when logged.

**Figure 10.** No Microsoft 365 records matched the selected account.

![Microsoft 365 account activity search with no results](screenshots/10_office_activity_no_results.png)

**Query 11 – Microsoft 365 coverage:** [`11_office_activity_coverage.kql`](../../detection-engineering/o-unc-103/queries/11_office_activity_coverage.kql)

```kusto
OfficeActivity
| where TimeGenerated >= ago(14d)
| summarize count()
```

Counts all available Microsoft 365 activity records. If the count is zero, record a coverage limitation.

**Figure 11.** The workspace-wide count was zero. Mailbox and file access could not be assessed from this source.

![Microsoft 365 coverage count of zero](screenshots/11_office_activity_coverage.png)


## Step 9 – Review background authentication

Complete the remaining network checks from Step 6 and review sign-ins that occur without a person actively signing in.

**Figure 12.** The second reviewed IPv4 address displayed zero VirusTotal detections, and the analyst recognized the internet provider.

![Sanitized second IPv4 reputation check](screenshots/12_ip_reputation_check_b.png)

**Query 12 – Noninteractive sign-ins:** [`12_noninteractive_sign_ins.kql`](../../detection-engineering/o-unc-103/queries/12_noninteractive_sign_ins.kql)

```kusto
AADNonInteractiveUserSignInLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| summarize Count=count() by IPAddress, ResultType
```

Groups background authentications by source IP and result. Verify unfamiliar sources or unexpected patterns.

**Figure 13.** The original query returned 12 groups: 1,500 success records and 25 other results. Repeated background sign-ins can be expected.

![Grouped background sign-in results](screenshots/13_noninteractive_sign_ins.png)

If IPv6 addresses, source networks or unexpected sessions cannot be validated, keep the findings open for further review.

## Step 10 – Verify Microsoft Graph activity coverage

**Query 13 – Graph activity coverage:** [`13_graph_activity_coverage.kql`](../../detection-engineering/o-unc-103/queries/13_graph_activity_coverage.kql)

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(14d)
| summarize count()
```

Counts records of requests to Microsoft cloud services. If results exist, investigate any suspicious application activity; if zero, document the gap.

**Figure 14.** The original Graph count was zero. Direct cloud API access could not be assessed from this table.

![Microsoft Graph coverage count of zero](screenshots/14_graph_activity_coverage.png)


## Step 11 – Test the hypothesis and choose a response

Validate suspicious events against independent records and authorized owner explanations. Distinguish confirmed unauthorized activity from legitimate operations, unresolved alerts and missing evidence.

| Outcome | What to do |
| --- | --- |
| **TRUE / Supported** | Preserve evidence, escalate to the authorized incident lead, contain safely, remove unauthorized access, recover services and review lessons learned. |
| **FALSE / Not supported in scope** | When coverage is adequate and activity is explained or no supporting evidence is found, document the scoped result and continue monitoring. |
| **INCONCLUSIVE** | Record missing or conflicting evidence, request additional records, review unresolved alerts and repeat the hunt. Escalate credible risks promptly. |

See [preventive mitigations](../../incident-response/o-unc-103/mitigations/README.md), [incident response actions and focused KQL](../../incident-response/o-unc-103/incident-response.md), and the [seven-step incident response process](../../incident-response/o-unc-103/README.md). Do not change credentials, disable accounts or modify production systems without authorized incident-response approval.

**Original hunt outcome:** No unauthorized access or O-UNC-103 activity was confirmed in the reviewed records. The hypothesis was not supported by the available evidence; overall assessment remained inconclusive because cloud audit coverage was missing and IPv6 activity and an alert were unresolved.

## Step 12 – Document and hand off

Use this checklist so a second analyst can repeat the hunt without assistance:

| What to record | Example |
| --- | --- |
| Hunt ID and hypothesis | PH-20261222-01, suspected unauthorized cloud identity use |
| Scope and UTC time range | Approved tenant/account; actual start and end times |
| Queries and coverage | Query IDs 01–14; log sources, record counts and missing data |
| Evidence | Event IDs, timestamps, approved screenshots and known network explanations |
| Assessment | Supported, not supported within scope, or inconclusive |
| Next actions | Unresolved alerts, missing records, assigned owner and due date |

Keep raw evidence in the approved private case repository; redact identifiers in public copies. Classify the original walkthrough as **CAT 0: Training and Exercises**. See the [TheHive-style incident report](../../incident-response/o-unc-103/incident-report.md), [MITRE ATT&CK mapping](mitre-attack/README.md) and [evidence index](screenshots/README.md).

### Actual incident report summary

**Summary:** On **December 22, 2026 HST (December 23 UTC)**, the **Cyber Threat Hunter** used Microsoft Defender Advanced Hunting to analyze Entra ID and Sentinel records, including repeated sign-ins and an incomplete MFA challenge. Two reviewed IPv4 sources had expected network explanations and zero VirusTotal vendor detections. No unauthorized access or O-UNC-103 activity was confirmed in the available records. The hunt was documented as **CAT 0: Training and Exercises**.

[Complete incident report, including evidence and limitations](../../incident-response/o-unc-103/incident-report.md).

**Interview explanation:** “I used Microsoft Entra ID and Defender Advanced Hunting to investigate sign-ins, validate network activity and review account changes. I found no confirmed compromise in the available evidence and documented missing cloud audit records and unresolved findings for follow-up.”

## Technical references

- [Entra sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins) · [Sign-in log fields](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Service principal logs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AADServicePrincipalSignInLogs) · [Directory audit logs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Noninteractive sign-ins](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadnoninteractiveusersigninlogs) · [Microsoft 365 activity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity) · [Graph activity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/microsoftgraphactivitylogs)
- [Sentinel transition to Defender](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender) · [CISA federal incident and vulnerability response playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf)
