# Troubleshooting, errors and fixes

| Problem | Fix or next action |
|---|---|
| Zero Sentinel records | Check workspace, date and connection; compare native Defender tables. |
| Sign-ins lack IPs | Run Q06A; verify upstream source and collection; use Graph coverage and mark app-IP search inconclusive. |
| IOC variable error | Select the entire query with the let statement; see [IOC variable not recognized](#ioc-variable-not-recognized). |
| Unknown app ID | Search Enterprise applications and App registrations; verify first-party ID from official vendor guidance and ask the owner. |
| Missing Graph scope | Review request context and permissions; blank scopes alone do not establish abuse. |
| No matching tokens | Compare populated IDs, source fields, time windows and successful sign-ins; do not infer absence of compromise. |
| No Azure/Key Vault records | Check subscription, resource inventory, diagnostics and retention; resource reads may not appear in Azure Activity. |

Never create resources solely to manufacture evidence. A zero result or unavailable log is not proof of absence. [Microsoft Entra retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) · [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)

**What is troubleshooting?** Troubleshooting means identifying why a tool or search did not produce the expected result. For example, a search may return no records because the selected workspace or time range is wrong. Verify the fix without treating missing data as proof of safety.

## IOC variable not recognized

**Error:** The query could not resolve the name IOCs.

1. Open [Q05A](../../../detection-engineering/storm-3429/queries/Q05A.kql).
2. Select the full query, including the `let IOCs = dynamic(...);` line and following search.
3. Click Run query.
4. Confirm the results: 17,023 total and 0 matches in the completed hunt.

![Figure 14: IOC variable error](../../../threat-hunt/storm-3429/screenshots/14_ioc_variable_error.png)

*Figure 14: IOC variable error.*

![Figure 15: IOC query error details](../../../threat-hunt/storm-3429/screenshots/15_ioc_error_details.png)

*Figure 15: IOC query error details.*

![Figure 16: Microsoft Graph IOC comparison results](../../../threat-hunt/storm-3429/screenshots/16_graph_ioc_results.png)

*Figure 16: Microsoft Graph IOC comparison results.*

## Zero records

A zero count may mean no matching activity or missing data. Run coverage queries, check correct workspace/date, review permissions and retention, and try the equivalent Defender-native table. Document unavailable data as not assessed.

[All troubleshooting guides](../../README.md)
