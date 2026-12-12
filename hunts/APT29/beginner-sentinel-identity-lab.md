# Beginner Sentinel lab: verify Entra sign-in coverage

**December 12, 2026:** Successful interactive sign-ins were visible in native Entra logs, but initial Sentinel searches returned no sign-in events. The diagnostic route was configured and reported saved, and Entra ID P2 was activated. Delivery of a post-setup test event has **not** been verified. No CaptiveCrunch indicator search was run; local exposure and impact remain **not assessed**.

## 1. Check the route

In an authorized lab tenant, open **Microsoft Entra admin center → Monitoring & health → Diagnostic settings**. Open the saved setting and verify **Send to Log Analytics workspace** points to the workspace you will search. The lab selected **AuditLogs** (directory changes), **SignInLogs** (sign-ins by people), **NonInteractiveUserSignInLogs** (background sign-ins on a user's behalf), and **ServicePrincipalSignInLogs** (sign-ins by applications). The exercise below tests only interactive sign-ins; check the other feeds independently. Microsoft 365 activity is a separate source.

[Microsoft's prerequisites](https://learn.microsoft.com/en-us/azure/sentinel/connect-azure-active-directory#prerequisites) require Entra ID P1 or P2 to ingest sign-in logs into Sentinel. Directory audit logs don't require either premium tier. Defender for Endpoint P2 is a different product. Check the workspace's ingestion and retention costs before enabling more sources.

## 2. Generate one normal sign-in

1. In a private browser window, sign in normally to an approved app with an approved lab account. No simulated attack or policy change is needed.
2. In **Entra → Monitoring & health → Sign-in logs → User sign-ins (interactive)**, find the event. Privately record the UTC event time, app, result, and correlation ID. Do not paste real identifiers or screenshots into GitHub.
3. Allow time after a new license or diagnostic route. [Microsoft's latency guidance](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-log-latency) notes first-time Log Analytics routing can take up to three days. If you tested immediately after upgrading, a fresh control after the entitlement has taken effect can help.

## 3. Match the same event in Sentinel

Open **Logs** in the destination workspace. Set the time picker to include the test date through the recheck. Replace the two example UTC timestamps with a fixed window around your test and replace the placeholder ID with the one you recorded privately.

```kusto
let StartUtc = datetime(2026-12-12T22:00:00Z);
let EndUtc = datetime(2026-12-12T22:30:00Z);
let TestCorrelationId = "REPLACE_WITH_LAB_CORRELATION_ID";
SigninLogs
| where CreatedDateTime between (StartUtc .. EndUtc)
| where CorrelationId =~ TestCorrelationId
| project CreatedDateTime, TimeGenerated, IngestedUtc=ingestion_time(), AppDisplayName, ResultType, CorrelationId
| order by CreatedDateTime asc
```

**Plain-English explanation (line numbers match the query):**

1. Set the start of the test window in UTC.
2. Set the end of that same window.
3. Enter the ID from the original sign-in.
4. Read the workspace table for interactive sign-ins.
5. Filter by when the sign-in started, not when it arrived.
6. Keep records with the matching ID, ignoring letter case.
7. Show the sign-in time, workspace record timestamp, ingestion time if available, and details needed to confirm the match.
8. Sort by the original sign-in time.

Compare the result to Entra by correlation ID, UTC event time, app, and outcome. A match verifies delivery for **one** test event. If the table is missing or zero rows return, check the workspace, saved categories, time picker, license, and ingestion delay. Recheck the same fixed window rather than assuming no sign-ins occurred.

## 4. Record the handoff

- Verify directory audit delivery separately in [`AuditLogs`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs). For timelines, use `ActivityDateTime` for audit events and [`CreatedDateTime`](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs) for interactive sign-ins.
- After the control passes, run the [coverage inventory](queries/00-coverage.kql), review warnings, and confirm which authorized logs cover the actual campaign dates. Today's test does not establish historical coverage.
- Until verified, record **ingestion validation pending**, not **no matches**. Keep raw logs, account identifiers, and billing details private.

**Interview:** I start by matching a normal sign-in at the source and in Sentinel. Then I verify which dates and feeds I can actually search before drawing a conclusion.

**Takeaway:** Seeing a sign-in in Entra does not prove it reached Sentinel.
