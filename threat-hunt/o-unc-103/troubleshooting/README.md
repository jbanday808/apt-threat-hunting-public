# Troubleshooting, errors and fixes

[Back to the proactive threat hunt](../README.md) · [Incident report](../incident-response/incident-report.md) · [KQL query reference](../queries/README.md)

Use this checklist when the hunt does not return the expected results. All example searches are read-only. Never treat an empty result as proof of no compromise.

## 1. No results after filtering for an account

**Observed:** The first account-specific query returned no results.

**Possible cause:** The query used a placeholder, an incorrect account value, a short time range or the wrong workspace.

**Fix:** Select the authorized Sentinel workspace and set a 14-day query range. First check which accounts have records:

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| summarize count() by UserPrincipalName
```

Then replace the example address with the exact account you are authorized to investigate:

```kusto
SigninLogs
| where TimeGenerated >= ago(14d)
| where UserPrincipalName =~ "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| project CreatedDateTime, IPAddress, AppDisplayName, ResultType
```

**Verification:** The corrected account query returned sign-in records. See [timeline evidence](../screenshots/05_sign_in_timeline_ip_context.png).

## 2. Where to run KQL: Azure or Defender?

**Issue:** The Sentinel interface is transitioning from Azure to Defender; Entra's sign-in page is a portal view rather than a KQL editor.

**Fix:** Open [Defender](https://security.microsoft.com/) → **Investigation & response → Hunting → Advanced hunting**; select the connected Sentinel workspace. Existing Sentinel tables such as `SigninLogs` can be queried there when onboarded and available.

```kusto
SigninLogs
| take 10
```

**Verification:** Sample sign-in records were returned in the lab. See [Microsoft's transition guidance](https://learn.microsoft.com/en-us/azure/sentinel/move-to-defender). If a table is unresolved, confirm the workspace and schema; contact the owner instead of bypassing permissions.

## 3. Sign-in error 50074: strong authentication required

**Observed:** A detailed failed event showed password accepted and the MFA challenge incomplete.

**Meaning:** Authentication did not complete. This is not a KQL error and does not prove the account was compromised.

**Fix / analyst action:** Verify the account, IP, device and timestamp with known activity; review related successful events; escalate an unrecognized attempt through the authorized security process. Review other nonzero result codes using the [Microsoft error code reference](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes) rather than assuming every interruption is malicious.

## 4. Service principal sign-ins: no results

**Observed:** The seven-day Service principal sign-ins portal view displayed no results.

**Fix:** Clear inappropriate filters, choose the intended period and confirm collection settings with the owner. Optional coverage query if the table exists:

```kusto
AADServicePrincipalSignInLogs
| where TimeGenerated >= ago(7d)
| summarize count()
```

**Disposition:** [Portal evidence](../screenshots/04_service_principal_no_results.png) confirms an empty view only. Application activity remains unassessed if logs are unavailable.

## 5. OfficeActivity and Graph activity return zero

**Observed:** Both 14-day coverage checks returned zero records.

```kusto
OfficeActivity
| where TimeGenerated >= ago(14d)
| summarize count()
```

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated >= ago(14d)
| summarize count()
```

**Fix:** Confirm the selected workspace and time range, and ask the tenant owner to verify Microsoft 365 audit and Graph log connections, licensing, retention and data arrival. Ingestion may incur costs; do not enable additional collection without approval.

**Disposition:** [OfficeActivity evidence](../screenshots/11_office_activity_coverage.png) · [Graph evidence](../screenshots/14_graph_activity_coverage.png). Neither source can establish whether resources were accessed in this period; record a coverage gap.

## 6. Audit record does not clearly identify the actor

**Observed:** The initial audit query only displayed the activity and outcome.

**Fix:** Extract a human username or application name from `InitiatedBy`.

```kusto
AuditLogs
| where TimeGenerated >= ago(14d)
| where tostring(TargetResources) contains "REPLACE_WITH_AUTHORIZED_ACCOUNT_UPN"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName),
                          tostring(InitiatedBy.app.displayName))
| project TimeGenerated, ActivityDisplayName, Actor, Result
```

**Verification:** [Actor results](../screenshots/09_audit_initiating_actor.png) showed examples of built-in Microsoft services. Confirm modified properties and authorized administrative activity before closing a finding.

## 7. IP reputation is clean but a Defender alert exists

**Observed:** Two reputation checks showed zero vendor detections; an IP entity pane separately displayed a medium alert.

**Fix:** Review the alert and its evidence in the authorized console, correlate the event with identity and session records, and verify expected network activity. Do not close the alert solely because a reputation service shows zero detections.

**Disposition:** Alert contents and additional IPv6 validation remain follow-up tasks, not confirmed compromise.

**Rule of thumb:** Verify data availability first; then evaluate behavior and corroborate findings. Record unresolved alerts and missing data instead of issuing an all-clear.
