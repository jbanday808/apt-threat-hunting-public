# KQL query reference

Each file is a read-only Microsoft Sentinel KQL example. The hunt used a real authorized account; its address is withheld in this public repository. Replace `REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN` with an authorized account in your own tenant. Set the intended time range and verify coverage. See the [walkthrough](../README.md) for placements and observed results.

| Query | Plain-language explanation |
| --- | --- |
| [01_verify_sign_in_logs.kql](01_verify_sign_in_logs.kql) | Verify that sign-in records are available. `take 10` shows up to ten sample rows. |
| [02_successful_sign_ins.kql](02_successful_sign_ins.kql) | Show successful logins and their source networks, accounts and applications. |
| [03_failed_sign_ins.kql](03_failed_sign_ins.kql) | Count unsuccessful or interrupted sign-ins by account, IP and result code. Review the failure reason rather than treating every failure as an attack. |
| [04_service_principal_sign_ins.kql](04_service_principal_sign_ins.kql) | Summarize application identity sign-ins and outcomes. A service principal is an identity used by an application. |
| [05_user_sign_in_timeline.kql](05_user_sign_in_timeline.kql) | Show when the selected account signed in, from where, which application was involved and the outcome. Newest events appear first. |
| [06_sign_in_result_counts.kql](06_sign_in_result_counts.kql) | Group sign-ins by source IP and outcome. A count is the number of log records per combination, not a count of attackers. |
| [07_audit_activity.kql](07_audit_activity.kql) | Show account-related administrative changes and whether each change succeeded. |
| [08_audit_change_details.kql](08_audit_change_details.kql) | Identify the initiating identity and inspect changed properties within the approved environment. Do not publish raw event contents. |
| [09_audit_initiating_actor.kql](09_audit_initiating_actor.kql) | Show who or what initiated each change. `coalesce` selects the first available username or application name. |
| [10_office_activity.kql](10_office_activity.kql) | Look for Microsoft 365 activities linked to the selected account, including mailbox or file operations if collected. |
| [11_office_activity_coverage.kql](11_office_activity_coverage.kql) | Count all available Microsoft 365 audit records in the selected period. Zero means no records returned, not proof of no activity. |
| [12_noninteractive_sign_ins.kql](12_noninteractive_sign_ins.kql) | Group background authentication events by IP and outcome. Background sign-ins can occur without someone manually signing in. |
| [13_graph_activity_coverage.kql](13_graph_activity_coverage.kql) | Count Microsoft Graph API activity records. Microsoft Graph allows approved applications to interact with Microsoft cloud services. |
| [14_discover_accounts.kql](14_discover_accounts.kql) | Troubleshooting: shows which accounts have sign-in records when an account-specific query returns nothing. |

Queries 2–4 are KQL equivalents of the initial portal checks; Query 8 is a detail-inspection option; Query 14 is a troubleshooting option. Do not treat unrun query results as observed evidence.
