# Troubleshooting

| Problem | Fix or next action |
|---|---|
| Zero Sentinel records | Check workspace, date and connection; compare native Defender tables. |
| Sign-ins lack IPs | Run Q06A; verify upstream source and collection; use Graph coverage and mark app-IP search inconclusive. |
| IOC variable error | Select the entire query with the let statement; see [errors and fixes](../errors-and-fixes/README.md). |
| Unknown app ID | Search Enterprise applications and App registrations; verify first-party ID from official vendor guidance and ask the owner. |
| Missing Graph scope | Review request context and permissions; blank scopes alone do not establish abuse. |
| No matching tokens | Compare populated IDs, source fields, time windows and successful sign-ins; do not infer absence of compromise. |
| No Azure/Key Vault records | Check subscription, resource inventory, diagnostics and retention; resource reads may not appear in Azure Activity. |

Never create resources solely to manufacture evidence. A zero result or unavailable log is not proof of absence. [Microsoft Entra retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) · [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
