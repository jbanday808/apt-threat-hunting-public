# SPL Query Catalog | Detection Engineering and Alert Fine-Tuning

[Detection Engineering home](README.md) · [Full beginner cheat sheet](detection-engineering-cheat-sheet/README.md)

**Author:** James Banday  
**Scope:** Authorized lab exercises, public threat research, fictional tests and read-only defensive templates. Workplace alerts, private employer data and proprietary assessment solutions are not included.

**What is SPL?** Search Processing Language is the language used by Splunk to search and summarize security records. For example, count Windows event records by source to check which logs are available.

**What is fine-tuning?** Refine an alert or review workflow to improve its usefulness without losing important evidence. A detection change needs testing, an approval decision and a rollback plan.

This catalog indexes **35 individually linked SPL files** from the public APT29 and WannaCry guides, along with additional examples in the Windows telemetry cheat sheet and two separate case studies. File existence has been checked; execution and validation status are documented in the original guides. The catalog does not imply that all query files are fine-tuned production rules.

## Start with the tuning example

[Alert fine-tuning and review model](detection-engineering-cheat-sheet/README.md#20-alert-fine-tuning--from-initial-alert-to-continuous-review) includes a fictional baseline search and a case-summary search, an eight-step workflow, validation checklist, and before-and-after metrics. Its illustrative dataset groups 120 notifications into 20 case summaries while retaining all 120 original records and all 20 distinct documented incidents. The 83.3% reduction is duplicate review workload, not a measured production false-positive reduction or response-time improvement.

## 01. APT29 lab: coverage, ingestion and controlled validation (18 files)

[Original walkthrough and evidence](../threat-hunt/APT29/beginner-spl-walkthrough.md) · [Lab query explanations](APT29/queries/lab/README.md). The source guide distinguishes fictional, manually imported and actual lab coverage checks. Verify source names, retention and data quality before interpreting a negative result.

| Purpose | SPL file |
|---|---|
| Make a three-row practice test | [01-practice-without-logs.spl](APT29/queries/lab/01-practice-without-logs.spl) |
| Inventory seven days of lab logs | [02-seven-day-source-inventory.spl](APT29/queries/lab/02-seven-day-source-inventory.spl) |
| Tell Splunk system logs from hunt data | [03-include-splunk-internal-inventory.spl](APT29/queries/lab/03-include-splunk-internal-inventory.spl) |
| Find likely Zeek, DNS, proxy or web feeds | [04-find-likely-network-sources.spl](APT29/queries/lab/04-find-likely-network-sources.spl) |
| Identify which input supplied Linux syslog | [05-linux-syslog-source-check.spl](APT29/queries/lab/05-linux-syslog-source-check.spl) |
| Check recent Windows and Sysmon delivery | [06-windows-and-sysmon-ingestion.spl](APT29/queries/lab/06-windows-and-sysmon-ingestion.spl) |
| Check for a fresh Sysmon process event | [07-sysmon-process-event-check.spl](APT29/queries/lab/07-sysmon-process-event-check.spl) |
| Check what Splunk received recently | [08-forwarder-late-arrivals.spl](APT29/queries/lab/08-forwarder-late-arrivals.spl) |
| Check whether a forwarder reached the receiver | [09-receiver-forwarder-metrics.spl](APT29/queries/lab/09-receiver-forwarder-metrics.spl) |
| Check whether Windows DNS queries are visible | [10-count-windows-dns-events.spl](APT29/queries/lab/10-count-windows-dns-events.spl) |
| Match the Windows DNS test by record ID | [11-match-native-sysmon-dns-record.spl](APT29/queries/lab/11-match-native-sysmon-dns-record.spl) |
| Count commonly requested Windows DNS names | [12-windows-dns-baseline.spl](APT29/queries/lab/12-windows-dns-baseline.spl) |
| Check retained logs for the campaign dates | [13-historical-campaign-coverage.spl](APT29/queries/lab/13-historical-campaign-coverage.spl) |
| Verify the imported Galaxy DNS test | [14-galaxy-dns-manual-import.spl](APT29/queries/lab/14-galaxy-dns-manual-import.spl) |
| Test an exact hostname match and a lookalike | [15-galaxy-dns-exact-match-test.spl](APT29/queries/lab/15-galaxy-dns-exact-match-test.spl) |
| Look for the handset test in current Splunk feeds | [16-handset-test-source-triage.spl](APT29/queries/lab/16-handset-test-source-triage.spl) |
| Open the raw Windows DNS event | [17-open-raw-sysmon-dns-record.spl](APT29/queries/lab/17-open-raw-sysmon-dns-record.spl) |
| Practice triage and a written handoff | [18-synthetic-dns-triage-and-handoff.spl](APT29/queries/lab/18-synthetic-dns-triage-and-handoff.spl) |

## 02. APT29 investigation: network and identity searches (5 files)

[Original query desk](APT29/queries/README.md). Read-only templates for approved logs and fictional practice data where applicable. An exact indicator match requires review of the source record.

| Purpose | SPL file |
|---|---|
| Verify which Zeek streams and dates are visible | [zeek-coverage.spl](APT29/queries/zeek-coverage.spl) |
| Check the Splunk indicator lookup before using it | [zeek-lookup-inventory.spl](APT29/queries/zeek-lookup-inventory.spl) |
| Match the chosen pack against stored Zeek events | [zeek-ioc-matches.spl](APT29/queries/zeek-ioc-matches.spl) |
| Read one connection, file, or certificate in the original logs | [zeek-evidence-pivot.spl](APT29/queries/zeek-evidence-pivot.spl) |
| Filter successful device-code sign-ins in authorized Entra logs | [device-code-signins.spl](APT29/queries/device-code-signins.spl) |

## 03. APT29 cloud investigation: identity and mailbox templates (7 files)

[Original cloud pivots guide](APT29/queries/cloud-pivots-spl.md). Templates for authorized identity and audit feeds, not claimed production runs. Check schema, approved scope and coverage first.

| Purpose | SPL file |
|---|---|
| Inventory identity feeds and compare event times | [01-identity-feed-coverage.spl](APT29/queries/cloud/01-identity-feed-coverage.spl) |
| Check for device registration after sign-in | [02-device-registration-follow-up.spl](APT29/queries/cloud/02-device-registration-follow-up.spl) |
| Review application and permission changes | [03-app-change-audit.spl](APT29/queries/cloud/03-app-change-audit.spl) |
| Check sign-ins by the affected workload principal | [04-workload-sign-ins.spl](APT29/queries/cloud/04-workload-sign-ins.spl) |
| Follow one user across both sign-in sources | [05-user-session-pivot.spl](APT29/queries/cloud/05-user-session-pivot.spl) |
| Check whether mailbox access was recorded | [06-mailbox-access-pivot.spl](APT29/queries/cloud/06-mailbox-access-pivot.spl) |
| Preview ten events to map the Entra source | [07-entra-source-preview.spl](APT29/queries/cloud/07-entra-source-preview.spl) |

## 04. WannaCry: fine-tuned follow-on SPL templates (5 files)

[Full five-search reference](wannacry/spl/README.md). Prepared for follow-on use; the original Windows investigation used PowerShell, Noriben and Sysmon rather than executing the SPL templates. Log coverage, exact file identity and action verification matter.

| Purpose | SPL file |
|---|---|
| Confirm Sysmon coverage | [01_sysmon_log_coverage.spl](wannacry/spl/01_sysmon_log_coverage.spl) |
| Compare an exact SHA-256 in process and library-load records | [02_exact_sample_hash.spl](wannacry/spl/02_exact_sample_hash.spl) |
| Distinguish a filename reference from process execution | [03_filename_process_context.spl](wannacry/spl/03_filename_process_context.spl) |
| Review file creation evidence | [04_file_creation_indicators.spl](wannacry/spl/04_file_creation_indicators.spl) |
| Review Defender detection and action records | [05_defender_detection_response.spl](wannacry/spl/05_defender_detection_response.spl) |

## 05. Windows telemetry and additional Splunk case studies

| Public study | Public query or evidence location |
|---|---|
| Windows image-load review | [Cheat sheet, section 9](detection-engineering-cheat-sheet/README.md#9-static-and-dynamic-analysis--verify-observed-behavior) |
| Recorded process, network, file and thread activity | [Cheat sheet, section 12](detection-engineering-cheat-sheet/README.md#12-potentially-unwanted-application-pua--investigate-recorded-evidence) |
| DLL and registry record review | [Cheat sheet, section 13](detection-engineering-cheat-sheet/README.md#13-suspicious-dll-activity--investigate-windows-registry-changes) |
| Recorded process relationship and event-source inventory | [Cheat sheet, section 14](detection-engineering-cheat-sheet/README.md#14-process-injection-and-memory-protection--correlate-static-and-recorded-evidence) |
| DLL-load summary and supporting event review | [Cheat sheet, section 15](detection-engineering-cheat-sheet/README.md#15-suspicious-dll-loading-and-thread-activity--correlate-static-and-recorded-evidence) |
| Historical access and registry records, advanced telemetry coverage | [Cheat sheet, sections 16–18](detection-engineering-cheat-sheet/README.md#16-credential-access-investigation--evaluate-the-evidence) |
| Baseline and refined alert review | [Cheat sheet, section 20](detection-engineering-cheat-sheet/README.md#20-alert-fine-tuning--from-initial-alert-to-continuous-review) |
| Agent Tesla: network records, DNS and FTP evidence review | [Documented Splunk case evidence](https://github.com/jbanday808/ai-powered-threat-detection-platform/tree/main/case-studies/agenttesla) |
| Remcos: recorded endpoint activity and dashboard panels | [Splunk dashboard report](https://github.com/jbanday808/ai-powered-threat-detection-platform/blob/main/case-studies/remcos/reports/splunk-threat-hunting-dashboard.md) |

## Detection quality and continuous improvement

| Measure | What it tells an analyst |
|---|---|
| Source coverage and field completeness | Whether expected logs and necessary attributes are available. |
| Ingestion delay | Time between recorded activity and arrival in the SIEM; check late and missing records separately. |
| Alert dispositions | Counts of confirmed relevant, authorized, incorrect and inconclusive alerts. |
| False-positive rate | Define the denominator before comparing rates; a smaller queue alone does not prove correctness. |
| Distinct incidents retained | Whether unrelated incidents and severity changes remain visible after tuning. |
| Time to review and response | Track separate timestamps and missing values; do not report a reduction without a measured baseline. |

**Review before deployment:** Confirm data quality, test known positives and benign controls, document the change, review in parallel, preserve raw records, obtain approval and define rollback. Keep the original detector available until the new logic has been validated.

## Why it matters

Reliable log ingestion and detection coverage help security teams distinguish real threats from routine activity. Clear queries, documented tests and evidence-based escalation improve analyst efficiency without overstating results or sacrificing important security visibility.

[Back to Detection Engineering](README.md)
