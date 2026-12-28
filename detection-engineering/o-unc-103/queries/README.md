# KQL query reference

[Proactive threat hunt guide](../../../threat-hunt/o-unc-103/README.md) · [Troubleshooting](../../../troubleshooting/threat-hunt/o-unc-103/README.md) · [Incident response KQL](../../../incident-response/o-unc-103/queries/README.md)

**What is KQL?** KQL (Kusto Query Language) is used to search and summarize data in Microsoft security tools. For example, an analyst can filter sign-in records to a particular time period and count them. A query only finds information present in the records being searched.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Before you begin

The hunt used a real authorized account; its address is withheld in the public files. Use an existing authorized Sentinel workspace in Microsoft Defender Advanced Hunting. Each query is read-only and includes a short overview and numbered line-by-line explanations.

1. Open the query required by the [12-step guide](../../../threat-hunt/o-unc-103/README.md).
2. Replace `REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN` with your authorized account; keep quotation marks.
3. Set the time filter to **Set in query** or an equal/broader range, paste the code and run one query at a time.
4. Save results privately and record the table, UTC time window, result count and any coverage limitation.

## Queries in investigation order

| Query | Walkthrough step | What it does |
| --- | --- | --- |
| [01_verify_sign_in_logs.kql](01_verify_sign_in_logs.kql) | Step 1 | Verify that sign-in records are available. `take 10` shows up to ten sample rows. |
| [02_successful_sign_ins.kql](02_successful_sign_ins.kql) | Step 2 | Show successful logins and their source networks, accounts and applications. |
| [03_failed_sign_ins.kql](03_failed_sign_ins.kql) | Step 3 | Count unsuccessful or interrupted sign-ins by account, IP and result code. Review the failure reason rather than treating every failure as an attack. |
| [04_service_principal_sign_ins.kql](04_service_principal_sign_ins.kql) | Step 4 | Summarize application identity sign-ins and outcomes. A service principal is an identity used by an application. |
| [05_user_sign_in_timeline.kql](05_user_sign_in_timeline.kql) | Step 5 | Show when the selected account signed in, from where, which application was involved and the outcome. Newest events appear first. |
| [06_sign_in_result_counts.kql](06_sign_in_result_counts.kql) | Step 5 | Group sign-ins by source IP and outcome. A count is the number of log records per combination, not a count of attackers. |
| [07_audit_activity.kql](07_audit_activity.kql) | Step 7 | Show account-related administrative changes and whether each change succeeded. |
| [08_audit_change_details.kql](08_audit_change_details.kql) | Step 7 | Identify the initiating identity and inspect changed properties within the approved environment. Do not publish raw event contents. |
| [09_audit_initiating_actor.kql](09_audit_initiating_actor.kql) | Step 7 | Show who or what initiated each change. `coalesce` selects the first available username or application name. |
| [10_office_activity.kql](10_office_activity.kql) | Step 8 | Look for Microsoft 365 activities linked to the selected account, including mailbox or file operations if collected. |
| [11_office_activity_coverage.kql](11_office_activity_coverage.kql) | Step 8 | Count all available Microsoft 365 audit records in the selected period. Zero means no records returned, not proof of no activity. |
| [12_noninteractive_sign_ins.kql](12_noninteractive_sign_ins.kql) | Step 9 | Group background authentication events by IP and outcome. Background sign-ins can occur without someone manually signing in. |
| [13_graph_activity_coverage.kql](13_graph_activity_coverage.kql) | Step 10 | Count Microsoft Graph API activity records. Microsoft Graph allows approved applications to interact with Microsoft cloud services. |
| [14_discover_accounts.kql](14_discover_accounts.kql) | Step 5 | Troubleshooting: shows which accounts have sign-in records when an account-specific query returns nothing. |

## Interpret the results

- Result code 0 indicates success; nonzero codes require review of their failure or interruption reason.
- A result count is a count of log records, not attackers or distinct people.
- Zero records or a missing table means coverage must be checked before drawing conclusions.

Queries 02–04 are KQL equivalents of the initial portal checks; Query 08 is an optional detail inspection, and Query 14 is an optional troubleshooting search. Do not treat unrun query results as observed evidence.
