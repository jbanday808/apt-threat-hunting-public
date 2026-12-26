# APT29 query desk

**Run in this order: check coverage → search for leads → verify the original records.** Use authorized logs only. These searches do not visit indicator destinations, block traffic, or change account/device settings. See the [proactive hunt playbook](../../../threat-hunt/APT29/proactive-hunt-playbook.md) for scoping, disposition, and reporting.

**AndroSnitch follow-up:** Use the [Splunk coverage and synthetic hash exercise](../../../threat-hunt/APT29/beginner-spl-walkthrough.md#8-androsnitch-coverage-and-sha-256-practice) for practice, or the [Sentinel indicator-intake query](../../../threat-hunt/APT29/iocs/defender-indicator-guide.md#8-verify-a-standalone-androsnitch-indicator) to check whether the public hash is saved and queryable. Neither is a device sighting.

| What you have | Open this section |
| --- | --- |
| Zeek JSON in Splunk | [Splunk: coverage, matches and evidence pivot](#1-splunk-zeek-json) |
| Zeek JSON in Sentinel, or no tenant logs yet | [Sentinel: workspace setup or inline practice](#2-sentinel--log-analytics-zeek-json) |
| Entra, Microsoft 365 or Defender XDR records | [Identity, endpoint and impact checks](#3-identity-endpoint-and-impact-queries) |

**New to SPL?** Start with the [step-by-step Splunk walkthrough](../../../threat-hunt/APT29/beginner-spl-walkthrough.md). The [handset exact-match exercise](../../../threat-hunt/APT29/beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it) uses one controlled import and two fictional rows. Use it to learn the logic, not to assess campaign exposure.

**What is SPL?** SPL (Search Processing Language) is Splunk's language for searching and summarizing security logs. For example, an analyst can count recorded sign-in events or search for a suspicious filename. The results depend on which records are available.

**What is KQL?** KQL (Kusto Query Language) is used to search and summarize data in Microsoft security tools. For example, an analyst can filter sign-in records to a particular time period and count them. A query only finds information present in the records being searched.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Download the annotated SPL files

Each file starts with the search. Copy the lines **above** the separator into **Search & Reporting** in **SPL** mode. The explanation below is a [Splunk search comment](https://help.splunk.com/en/splunk-enterprise/search/search-manual/10.6/use-the-search-app/add-comments-to-searches), numbered to match the query lines. It includes what to change, what to expect, and what the evidence cannot prove. Numbering restarts in every file.

### Splunk lab and practice searches

[Open the lab query reference](lab/README.md) for all 18 lab SPL searches and three Sentinel KQL coverage checks.

Use these for the [beginner walkthrough](../../../threat-hunt/APT29/beginner-spl-walkthrough.md). Start with Log Inventory before interpreting an empty search. **01 and 18** generate fictional records; **14 and 15** use the manually imported Galaxy practice event. Other files are lab coverage and troubleshooting checks. The **10- and 15-minute delivery checks** use the same logic; the file notes show which time filter to change.

| What you want to check | SPL file |
| --- | --- |
| Make a three-row practice test | [01-practice-without-logs.spl](lab/01-practice-without-logs.spl) |
| Inventory seven days of lab logs | [02-seven-day-source-inventory.spl](lab/02-seven-day-source-inventory.spl) |
| Tell Splunk system logs from hunt data | [03-include-splunk-internal-inventory.spl](lab/03-include-splunk-internal-inventory.spl) |
| Find likely Zeek, DNS, proxy or web feeds | [04-find-likely-network-sources.spl](lab/04-find-likely-network-sources.spl) |
| Identify which input supplied Linux syslog | [05-linux-syslog-source-check.spl](lab/05-linux-syslog-source-check.spl) |
| Check recent Windows and Sysmon delivery | [06-windows-and-sysmon-ingestion.spl](lab/06-windows-and-sysmon-ingestion.spl) |
| Check for a fresh Sysmon process event | [07-sysmon-process-event-check.spl](lab/07-sysmon-process-event-check.spl) |
| Check what Splunk received recently | [08-forwarder-late-arrivals.spl](lab/08-forwarder-late-arrivals.spl) |
| Check whether a forwarder reached the receiver | [09-receiver-forwarder-metrics.spl](lab/09-receiver-forwarder-metrics.spl) |
| Check whether Windows DNS queries are visible | [10-count-windows-dns-events.spl](lab/10-count-windows-dns-events.spl) |
| Match the Windows DNS test by record ID | [11-match-native-sysmon-dns-record.spl](lab/11-match-native-sysmon-dns-record.spl) |
| Count commonly requested Windows DNS names | [12-windows-dns-baseline.spl](lab/12-windows-dns-baseline.spl) |
| Check retained logs for the campaign dates | [13-historical-campaign-coverage.spl](lab/13-historical-campaign-coverage.spl) |
| Verify the imported Galaxy DNS test | [14-galaxy-dns-manual-import.spl](lab/14-galaxy-dns-manual-import.spl) |
| Test an exact hostname match and a lookalike | [15-galaxy-dns-exact-match-test.spl](lab/15-galaxy-dns-exact-match-test.spl) |
| Look for the handset test in current Splunk feeds | [16-handset-test-source-triage.spl](lab/16-handset-test-source-triage.spl) |
| Open the raw Windows DNS event | [17-open-raw-sysmon-dns-record.spl](lab/17-open-raw-sysmon-dns-record.spl) |
| Practice triage and a written handoff | [18-synthetic-dns-triage-and-handoff.spl](lab/18-synthetic-dns-triage-and-handoff.spl) |

### Zeek and approved identity searches

The Zeek examples default to the fictional training pack where applicable. Run a campaign query only after verifying the approved source and window. The Entra device-code example is separate from the mobile campaign.

| What you want to check | SPL file |
| --- | --- |
| Verify which Zeek streams and dates are visible | [zeek-coverage.spl](zeek-coverage.spl) |
| Check the Splunk indicator lookup before using it | [zeek-lookup-inventory.spl](zeek-lookup-inventory.spl) |
| Match the chosen pack against stored Zeek events | [zeek-ioc-matches.spl](zeek-ioc-matches.spl) |
| Read one connection, file, or certificate in the original logs | [zeek-evidence-pivot.spl](zeek-evidence-pivot.spl) |
| Filter successful device-code sign-ins in authorized Entra logs | [device-code-signins.spl](device-code-signins.spl) |

### Cloud follow-up searches

Follow the [cloud pivots guide](cloud-pivots-spl.md) for scope and order. These are read-only templates for approved identity or mailbox feeds. This repository does not claim that the cloud queries were run against production.

| What you want to check | SPL file |
| --- | --- |
| Inventory identity feeds and compare event times | [01-identity-feed-coverage.spl](cloud/01-identity-feed-coverage.spl) |
| Check for device registration after sign-in | [02-device-registration-follow-up.spl](cloud/02-device-registration-follow-up.spl) |
| Review application and permission changes | [03-app-change-audit.spl](cloud/03-app-change-audit.spl) |
| Check sign-ins by the affected workload principal | [04-workload-sign-ins.spl](cloud/04-workload-sign-ins.spl) |
| Follow one user across both sign-in sources | [05-user-session-pivot.spl](cloud/05-user-session-pivot.spl) |
| Check whether mailbox access was recorded | [06-mailbox-access-pivot.spl](cloud/06-mailbox-access-pivot.spl) |
| Preview ten events to map the Entra source | [07-entra-source-preview.spl](cloud/07-entra-source-preview.spl) |

## Before you run anything

1. **Pick one route.** Choose [Poisoned Source or CaptiveCrunch](../../../threat-hunt/APT29/README.md#run-in-this-order). Do not combine the indicator packs. Crop Up is context only. Synthetic records belong to the lab, not to the internal hunt.
2. **Set scope.** Record the authorized tenant/workspace, sensor or device group, source/index, and exact UTC start and end. In a shared index or workspace, verify authorization and apply the required scope to every branch before a summary or correlation. A default 14- or 30-day filter is not evidence that campaign dates are covered.
3. **Open a known event.** Compare it with the original source. Check event time, the recorded identifiers, and the fields the query needs. If you cannot establish coverage, document the gap before interpreting an empty search.
4. **Read the notes.** The standalone files have plain-English notes beneath the executable lines. KQL uses `//`; SPL uses triple-backtick comments. Treat comments as guidance, not query output.

## 1. Splunk: Zeek JSON

### Set up once

1. Open **Search & Reporting**. Replace `YOUR_ZEEK_INDEX` and `TRAINING_SENSOR` in each search. The Splunk `host` must identify the sensor; the HTTP host is a separate field in the original JSON. Confirm one Zeek JSON object per `_raw` and the [SPL1 JSON functions](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.1/evaluation-functions/json-functions).
2. Map the sourcetypes: `zeek:dns`, `zeek:conn`, `zeek:ssl`, `zeek:http`, `zeek:files`, and `zeek:x509`. Use the authorized time picker window. For the [synthetic logs](../../../threat-hunt/APT29/zeek/synthetic/), use a **test index**, map the fractional Unix `ts` to Splunk event time (`_time`), set `host=TRAINING_SENSOR`, and use the matching sourcetype for each file. Add the fixture window to the first search line:

   ```spl
   index=YOUR_ZEEK_INDEX host=TRAINING_SENSOR earliest=1767268800 latest=1767268805
   ```

   **What it does:** Restricts the search to the training sensor and fixed fixture window.

   Keep the original search’s sourcetype filter on that same line. This window is January 1, 2026, 12:00:00 inclusive to 12:00:05 exclusive UTC. If the old events are not present or test ingestion is not approved, use the [offline Zeek commands](../../../threat-hunt/APT29/zeek/commands.md) or inline KQL below.

3. For the IOC search only, [generate the lookup CSV](../../../threat-hunt/APT29/zeek/commands.md#1-select-the-input-and-a-single-ioc-pack) for the selected pack. Have the Splunk lookup owner make it available in the search app as `apt29_hunt_iocs.csv`. Verify the campaign and type counts before searching:

   ```spl
   | inputlookup apt29_hunt_iocs.csv
   | stats count BY campaign type
   ```

   **What it does:** Counts rows in the Splunk indicator lookup by campaign and indicator type.

### Run the three searches

1. **Check coverage:** Run [`zeek-coverage.spl`](zeek-coverage.spl). Confirm log types and earliest/latest event times. Compare native Zeek timestamps with Splunk `_time`; `_indextime - _time` measures indexing delay, not event duration. A missing stream or empty time window is a coverage gap.
2. **Find matches:** In [`zeek-ioc-matches.spl`](zeek-ioc-matches.spl), set `campaign` to your loaded pack. Run it and inspect one hit in `_raw`. The search checks typed fields: DNS questions and answers, connection destinations, TLS server names, HTTP hosts and file SHA-256. Domain comparison is by exact normalized name, not implicit subdomains. The lookup does not cover IPv6. Review search-job warnings, especially truncated `mvexpand` results.
3. **Verify a lead:** In [`zeek-evidence-pivot.spl`](zeek-evidence-pivot.spl), set one `wanted_field` and its exact `wanted_value`. Choose `uid` for a connection, `fuid` for a file, or `fingerprint` for a certificate. Use the original JSON and event time to verify the relationship before reporting it.

**Try the pivot:** In the lab, `uid=CTlsA01` returns the connection and TLS records. Copy `cert_chain_fps[0]` from the TLS record and rerun for `fingerprint`; it returns the certificate record. For the file path, look up `CHttpB01`, copy the response file ID from `resp_fuids`, then rerun for `fuid=FStatus01`. A DNS lookup is not a visit; a TLS handshake and a file hash do not prove execution.

### Verify the SPL results

| Search | What to verify next |
| --- | --- |
| [Zeek coverage](zeek-coverage.spl) | Trace a known event from Zeek to Splunk and compare event time with index time. |
| [Zeek indicator matches](zeek-ioc-matches.spl) | Count records separately from field matches and inspect the source event. |
| [Zeek evidence pivot](zeek-evidence-pivot.spl) | Check what the records establish and document the limits. A TLS handshake does not establish file execution. |
| [Entra device-code sign-ins](device-code-signins.spl) | Use native Entra and workload records to verify the session; a successful sign-in is not compromise. |

The bundled Zeek data is a practice example, not an internal hunt finding.

## 2. Sentinel / Log Analytics: Zeek JSON

### Practice without importing logs

1. From the repository root, run:

   ```bash
   python3 threat-hunt/APT29/lab/zeek_kql.py 11
   python3 threat-hunt/APT29/lab/zeek_kql.py 12
   python3 threat-hunt/APT29/lab/zeek_kql.py 13
   ```

   **What it does:** Prints the generated KQL for three training checks so you can review the queries.

2. Run each command separately and paste its **printed KQL** into a compatible KQL editor. Start with 11 for coverage, then 12 for matches and 13 for the connection pivot. The helper includes the fixture data and lookup inline. It does not need a connector or watchlist and cannot measure real ingestion delay.

### Run in an authorized workspace

1. In **Logs**, verify your workspace and run `Zeek_CL | getschema` if your example table is named `Zeek_CL`. Open an original event. These files expect `TimeGenerated` (Zeek event time), `Sensor`, `LogType` (`dns|conn|ssl|http|files|x509`) and `Event` (the native JSON object). Map your actual columns and parse raw text if needed. For historical backfill, [check whether Azure used receipt time for TimeGenerated](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-ingestion-time#check-ingestion-time). If it did, find known rows in the stored time window, then apply the historical filter to the native event timestamp; otherwise filtering on stored time can miss them.
2. For **12**, have the workspace owner import the selected CSV into the Sentinel **watchlist** `apt29_hunt_iocs`, with `indicator` as the SearchKey. The fields are `campaign,type,indicator,context,source_url`. Defender indicators and STIX/TI imports are separate. Verify the loaded pack:

   ```kusto
   _GetWatchlist('apt29_hunt_iocs')
   | summarize Rows=count() by tostring(campaign), IocType=tostring(type)
   ```

   **What it does:** Counts rows in the Sentinel watchlist by campaign and indicator type.

3. Set `Start` (inclusive), `End` (exclusive) and `ScopeSensor` in each query. In 12, also set `Campaign`. Align the portal time picker. Run [11: coverage](11-zeek-coverage.kql), then [12: matches](12-zeek-ioc-matches.kql). Confirm the correct sensor and campaign before moving on.
4. Open [13: evidence pivot](13-zeek-evidence-pivot.kql). Set only one of `WantedUid`, `WantedFuid`, or `WantedFingerprint`; clear the other two. Read the original `Event`. If a certificate was logged in an earlier rotation, expand only within the approved scope.

**Training checkpoint (SPL or KQL):** Expect **12 records across six log types** and **9 field matches**, not nine visits or incidents. DNS questions: 2; DNS answers: 3; connection destinations: 2; TLS server name: 1; file SHA-256: 1; HTTP hosts: 0. The `CTlsA01` pivot returns two records: connection and TLS. Its leaf fingerprint returns an `x509` record. If the counts differ, check the date range, scope, lookup, field mapping and query warnings before proceeding.

## 3. Identity, endpoint, and impact queries

Sentinel **Logs** and **Defender Advanced Hunting** use different tables. Open [setup and console instructions](../../../threat-hunt/APT29/setup-guide.md) if you are starting from a new checkout. Use the sequence that fits the lead; you do not need to run every query.

### Follow a cloud identity or mailbox lead

1. **Check the data first:** In Sentinel Logs, run **00** to check retained sign-in/audit records, then **08** to see actual action names. Compare a known native success and failure. In Splunk, use the [cloud coverage check](cloud-pivots-spl.md#1-establish-coverage-and-identify-a-successful-device-code-sign-in).
2. **Check the session or device:** Run **01 → 02** for a successful device-code sign-in followed by a registration. Use the same Entra tenant and initiating user object ID; inspect the original records and confirm the enrollment was not approved. A two-hour correlation is a lead, not proof of abuse.
3. **Check app changes separately:** Run **03 → 04**. In 04, set `ExpectedTenant` and `PrincipalObjectID` to the verified Entra tenant and affected service-principal object ID, not the application/client ID. Check the change ticket, actor, timestamp, result and resource in the original records.
4. **Check what was accessed:** Use **06 → 05** for a credible mapped user/mailbox lead. In 06, set `ExpectedTenant` and `ActorObjectID` using Entra IDs. In 05, use the Office organization ID as recorded in mailbox audit and the mailbox owner’s UPN. Verify the acting user or app, Bind versus Sync, and session context in Purview. A sign-in is not proof of mailbox access; access is not proof of disclosure.

### Follow a mapped endpoint lead

1. In **Defender → Investigation & response → Hunting → Advanced hunting**, follow the [known-device visibility check](../../../threat-hunt/APT29/reference/defender-advanced-hunting.md#3-prove-visibility-before-looking-for-indicators). Verify the intended tenant, authorized device group, event tables, and retained time window. Copy the Defender for Endpoint device ID, not the Entra device ID.
2. Run **07** for endpoint network context, then choose **09 for CaptiveCrunch** or **10 for Poisoned Source**. Paste and run the network block first, then run the file block separately. Limit each branch to the authorized devices and UTC dates. Defender domain searches may include subdomains; check the observed hostname rather than comparing totals across tools.
3. Check the original device record. If you have a verified file SHA-256, use **14** for the recorded process image. A matching file event is not execution, and missing hashes or devices make a negative result inconclusive. For Poisoned Source patch triage, use **15** where supported and compare against dated device-management records. Current vulnerability inventory does not prove historical patch status or exploitation.

### Query reference by question

| Question and order | Sentinel / Log Analytics | Microsoft Defender XDR | Splunk with the corresponding data |
| --- | --- | --- | --- |
| Did relevant sources and operation names exist? | [00: coverage](00-coverage.kql), [08: operation inventory](08-audit-operation-inventory.kql) | Check device onboarding, event and hash availability in the [Defender walkthrough](../../../threat-hunt/APT29/reference/defender-advanced-hunting.md). | [Cloud search preparation](cloud-pivots-spl.md) |
| Did a successful device-code sign-in precede a registration by the same tenant/user? | [01: sign-ins](01-device-code-signins.kql), [02: registration](02-device-registration-correlation.kql); [synthetic control](../../../threat-hunt/APT29/lab/README.md) | Use Entra native records to verify authentication. | [Device-code search](device-code-signins.spl), then [registration pivot](cloud-pivots-spl.md#2-check-for-a-subsequent-device-registration) |
| Were app permissions or credentials changed, and did the affected principal sign in? | [03: app changes](03-application-changes.kql), [04: workload sign-ins](04-workload-signins.kql) | Validate approval and enterprise-app object ID with the app owner. | [App and workload pivots](cloud-pivots-spl.md#3-review-app-changes-and-workload-sign-ins) |
| Which sessions and mailbox actions are documented? | [06: user/session](06-user-session-pivot.kql), [05: mailbox audit](05-mailbox-access.kql) | Verify session and Bind/Sync details in native Purview. | [User and mailbox pivots](cloud-pivots-spl.md#4-check-user-sessions-and-mailbox-impact) |
| Did a mapped endpoint contact a destination, receive a file or run it? | Use Defender queries here only if the matching XDR tables are connected. | [07: device network](07-endpoint-network-mde.kql), **one** of [09: CaptiveCrunch](09-captivecrunch-ioc-matches-mde.kql) / [10: Poisoned Source](10-poisoned-source-mobile-ioc-matches-mde.kql), [14: process image](14-process-execution-mde.kql) | Use scoped Zeek pivots for network facts; endpoint execution requires EDR, not web logs. |
| Is a reported mobile CVE in the mapped device's current inventory? | For historical evidence, use timestamped MDM/MTD exports from the exposure window. | [15: Poisoned Source vulnerability inventory](15-poisoned-source-cve-inventory-mde.kql), where supported | Use inventory records from the device owner; an unreported CVE is not proof of a patch. |

## Record the result

Save the query file and Git revision, case ID, approved scope, actual parameters, UTC window, coverage checks, original record IDs, warnings, distinct assets and next owner in the approved case system. Do not publish raw logs or private identifiers.

- **No matches in the records reviewed:** only after coverage is verified for that scope.
- **Inconclusive:** the required sources, fields, devices or dates were missing.
- **Lead requiring validation:** a hit needs an original record and independent corroboration.
- **Escalate:** corroborated unauthorized activity goes through the approved [incident response playbook](../../../incident-response/APT29/incident-response-and-mitigation.md).
