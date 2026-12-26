# Sanitized evidence index

[Proactive threat hunt](../README.md) · [Incident report](../../../incident-response/o-unc-103/incident-report.md)

**How to read the screenshots:** Each numbered figure documents a recorded step or result. For example, a successful log-matching screenshot shows that a specific record was found; it does not establish a broader incident. Public images are evidence references, not raw private records.

## Before you begin

The original 14 screenshots were captured during a real authorized walkthrough on December 22, 2026 HST. Public image copies are opaque-redacted; originals remain private. Counts are unchanged. Figures are reference examples, not expected identical results in another tenant.

## Evidence by investigation step

| Figure | Screenshot | Guide step | What the figure shows |
| --- | --- | --- | --- |
| 01 | [sign in date range](01_sign_in_date_range.png) | Step 1 | Seven-day date range and log availability. |
| 02 | [successful sign ins](02_successful_sign_ins.png) | Step 2 | Successful sign-in events visible. |
| 03 | [failed sign ins](03_failed_sign_ins.png) | Step 3 | Failed sign-in events visible. |
| 04 | [service principal no results](04_service_principal_no_results.png) | Step 4 | No results in service principal view. |
| 05 | [sign in timeline ip context](05_sign_in_timeline_ip_context.png) | Step 5 | Timeline and IP context; one medium alert visible, not reviewed. |
| 06 | [sign in result counts](06_sign_in_result_counts.png) | Step 5 | Six grouped rows; 44 successful and four nonzero-result records. |
| 07 | [ip reputation check a](07_ip_reputation_check_a.png) | Step 6 | Zero vendor detections; first network explained by authorized remote desktop activity. |
| 08 | [audit activity](08_audit_activity.png) | Step 7 | 16 matching audit records. |
| 09 | [audit initiating actor](09_audit_initiating_actor.png) | Step 7 | Examples of Microsoft authentication and licensing service actors. |
| 10 | [office activity no results](10_office_activity_no_results.png) | Step 8 | No matching account records. |
| 11 | [office activity coverage](11_office_activity_coverage.png) | Step 8 | Zero Microsoft 365 audit records. |
| 12 | [ip reputation check b](12_ip_reputation_check_b.png) | 9 (network follow-up) | Zero vendor detections; known internet provider. |
| 13 | [noninteractive sign ins](13_noninteractive_sign_ins.png) | Step 9 | 12 groups; 1,500 success records and 25 other results. |
| 14 | [graph activity coverage](14_graph_activity_coverage.png) | Step 10 | Zero Microsoft Graph records. |

## Capture and document your own evidence

1. Complete each step in the [hunt walkthrough](../README.md) in an authorized workspace.
2. Record the query ID, actual UTC time range, result count and relevant event identifiers in the private case.
3. Save a screenshot of the relevant result as `01_name.png`, `02_name.png`, and so on. Preserve originals privately.
4. Mask account names, IP addresses, tenant/workspace IDs, request IDs, precise event timestamps, and any other sensitive details before sharing externally.
5. Link each figure to the relevant finding in the incident report. Document empty or unreviewed data instead of claiming compromise was ruled out.
