# APT29 query desk

**Start with coverage → search for matches → verify the original records.** Use authorized data only. These searches are read-only; they do not visit or block an indicator.

The numbered KQL and `.spl` files have plain-English notes below the search. The SPL notes use Splunk’s [triple-backtick comment syntax](https://help.splunk.com/en/splunk-enterprise/search/search-manual/9.3/using-the-search-app/add-comments-to-searches), not KQL’s `//` syntax. Use the [campaign selector](../README.md#current-public-source-report) if you are unsure which set to run.

| If your data is in… | Start here |
| --- | --- |
| **Splunk** with Zeek JSON | [Three Zeek SPL searches](#1-splunk-zeek-json) |
| **Sentinel / Log Analytics** with Zeek data, or no lab data yet | [Zeek KQL and inline practice](#2-sentinel--log-analytics-zeek-json) |
| **Entra, Microsoft 365, or Defender XDR** | [Identity, endpoint, and impact queries](#3-identity-endpoint-and-impact-queries) |

## 1. Splunk: Zeek JSON

### Set up once

1. Open **Search & Reporting**. In each SPL file, replace `YOUR_ZEEK_INDEX` with your approved index and `TRAINING_SENSOR` with the Splunk `host` for your sensor. The searches expect one Zeek JSON event per `_raw` and one sensor per `host`. Map your sourcetypes to `zeek:dns`, `zeek:conn`, `zeek:ssl`, `zeek:http`, `zeek:files`, and `zeek:x509` or edit the searches to match your labels. The Zeek HTTP host is read from the JSON; it is not the Splunk `host`. These searches use [SPL1 JSON functions](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.1/evaluation-functions/json-functions).
2. Set a bounded event-time range. For the [synthetic fixtures](../zeek/synthetic/), use a **test index**, map fractional Unix `ts` to `_time`, and assign `TRAINING_SENSOR` and the matching sourcetype at ingest. Add `earliest=1767268800 latest=1767268805` to the first line of each search for the five-second fixture window. If you cannot ingest test data, use the [offline Zeek exercise](../zeek/commands.md) or [inline KQL](#2-sentinel--log-analytics-zeek-json).
3. For the match search only, [generate the lookup CSV](../zeek/commands.md) for **one** campaign. Have the lookup owner make it readable in the Splunk app as `apt29_hunt_iocs.csv`. In the query, set `campaign` to that pack (`training` for the fixture). Check that the lookup loaded before interpreting a zero:

   ```spl
   | inputlookup apt29_hunt_iocs.csv
   | stats count by campaign type
   ```

### Run the three searches

| Step | Query | What to do with the result |
| --- | --- | --- |
| **1. Check coverage** | [`zeek-coverage.spl`](zeek-coverage.spl) | Confirm the expected sensor, log types, and event window. Compare parsed Zeek timestamps with Splunk event time. Review indexing delay separately. |
| **2. Match indicators** | [`zeek-ioc-matches.spl`](zeek-ioc-matches.spl) | Compare DNS questions and answers, destination IPv4 addresses, TLS server names, HTTP hosts, and SHA-256 values with the selected pack. Domains match exact normalized names, not their subdomains. IPv6 is not covered by this lookup. |
| **3. Verify a lead** | [`zeek-evidence-pivot.spl`](zeek-evidence-pivot.spl) | Set one pair: `wanted_field="uid"` for a connection, `"fuid"` for a file, or `"fingerprint"` for a certificate. Put the exact identifier in `wanted_value`. Read the original event in `_raw` before drawing a conclusion. |

**Pivot example:** Leave the default `uid` and `CTlsA01` to retrieve its connection and TLS records. Open the TLS event, copy `cert_chain_fps[0]`, then rerun with `wanted_field="fingerprint"` and that value. For an HTTP file, use `CHttpB01`, then copy its `resp_fuids` entry and rerun with `wanted_field="fuid"`.

**Interpretation:** A DNS match can be a lookup without a connection. A hash match alone doesn't show execution. Check search-job warnings (especially for `mvexpand`), verify a known event, and record gaps before reporting no matches.

### Explain the four SPL searches in an interview

| Search | What I would say | What I would verify next |
| --- | --- | --- |
| [Zeek coverage](zeek-coverage.spl) | I check which logs and dates are actually searchable before looking for indicators. | Trace a known event from Zeek to Splunk and compare event time with index time. |
| [Zeek indicator matches](zeek-ioc-matches.spl) | I compare one campaign at a time and keep types separate, so a domain is not compared with an IP or file hash. | Count records separately from field matches and inspect the source event. |
| [Zeek evidence pivot](zeek-evidence-pivot.spl) | I follow one exact connection, file, or certificate ID and use the originals to build the timeline. | Explain what the records prove, and what they cannot prove. A TLS handshake does not establish file execution. |
| [Entra device-code sign-ins](device-code-signins.spl) | I filter for successful device-code sign-ins, then check who initiated the sign-in and what the session accessed. | Use native Entra and workload records to verify the session; a successful sign-in is not compromise. |

**Spoken summary:** “I start by proving coverage. Then I search for leads and check each one against the original evidence. If I can’t see the right logs or dates, I report a visibility gap, not a clean result.” The bundled Zeek data is a practice example, not an internal hunt finding.

## 2. Sentinel / Log Analytics: Zeek JSON

**Practice without importing logs:** From the repo root, run `python3 hunts/APT29/lab/zeek_kql.py 12` and paste the printed KQL into a compatible editor. Change `12` to `11` for coverage or `13` for the connection pivot. This uses inline synthetic data: no connector, tenant logs, or watchlist. It cannot measure real ingestion delay.

**Use an authorized workspace:**

1. In **Logs**, verify the table schema (`Zeek_CL | getschema` for the example table) and open a known event. These files expect `TimeGenerated` (Zeek event time), `Sensor` (sensor name), `LogType` (`dns|conn|ssl|http|files|x509`), and `Event` (the original JSON object). Map your actual fields first. For raw JSON text, parse it into `Event`; do not silently substitute ingestion time for event time. For historical backfill, [check whether Azure replaced `TimeGenerated` with receipt time](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/data-ingestion-time#check-ingestion-time). If it did, first find known rows in the stored time window, then filter using the native event timestamp.
2. For query 12, have the workspace owner import the CSV as the **Sentinel watchlist** `apt29_hunt_iocs`, with `indicator` as its SearchKey. Expected columns: `campaign,type,indicator,context,source_url`. Defender indicators and STIX/TI imports do not populate this watchlist. Verify it with:

   ```kusto
   _GetWatchlist('apt29_hunt_iocs')
   | summarize Rows=count() by tostring(campaign), IocType=tostring(type)
   ```

3. Set `Start` (inclusive), `End` (exclusive), and `ScopeSensor` in each query; also set `Campaign` in 12. Align the portal time picker, then run [11: coverage](11-zeek-coverage.kql) → [12: matches](12-zeek-ioc-matches.kql) → [13: evidence pivot](13-zeek-evidence-pivot.kql). In query 13, set only one of `WantedUid`, `WantedFuid`, or `WantedFingerprint`; clear the other two. Keep the original `Event` and source IDs to support your finding. If a certificate was logged earlier, expand the window only within the approved scope.

**Training checkpoint (SPL or KQL):** Expect **12 records across six log types** and **9 field matches**, not nine events or incidents. Breakdown: DNS questions 2, DNS answers 3, connection destinations 2, TLS server names 1, file SHA-256 1, HTTP hosts 0. The `CTlsA01` pivot returns the connection and TLS records; its leaf certificate fingerprint returns an `x509` record. A real campaign pack should not match the synthetic data.

## 3. Identity, endpoint, and impact queries

Sentinel KQL and Defender Advanced Hunting KQL use different tables. Installing either product does not give it Zeek or third-party log coverage automatically.

| Question and order | Sentinel / Log Analytics | Microsoft Defender XDR | Splunk with the corresponding data |
| --- | --- | --- | --- |
| Did relevant sources and operation names exist? | [00: coverage](00-coverage.kql), [08: operation inventory](08-audit-operation-inventory.kql) | Check device onboarding, event and hash availability in the [Defender walkthrough](../defender-advanced-hunting.md). | [Cloud search preparation](cloud-pivots-spl.md) |
| Did a successful device-code sign-in precede a registration by the same tenant/user? | [01: sign-ins](01-device-code-signins.kql), [02: registration](02-device-registration-correlation.kql); [synthetic control](../lab/README.md) | Use Entra native records to verify authentication. | [Device-code search](device-code-signins.spl), then [registration pivot](cloud-pivots-spl.md#2-check-for-a-subsequent-device-registration) |
| Were app permissions or credentials changed, and did the affected principal sign in? | [03: app changes](03-application-changes.kql), [04: workload sign-ins](04-workload-signins.kql) | Validate approval and enterprise-app object ID with the app owner. | [App and workload pivots](cloud-pivots-spl.md#3-review-app-changes-and-workload-sign-ins) |
| Which sessions and mailbox actions are documented? | [06: user/session](06-user-session-pivot.kql), [05: mailbox audit](05-mailbox-access.kql) | Verify session and Bind/Sync details in native Purview. | [User and mailbox pivots](cloud-pivots-spl.md#4-check-user-sessions-and-mailbox-impact) |
| Did a mapped endpoint contact a destination, receive a file or run it? | Use Defender queries here only if the matching XDR tables are connected. | [07: device network](07-endpoint-network-mde.kql), **one** of [09: CaptiveCrunch](09-captivecrunch-ioc-matches-mde.kql) / [10: Poisoned Source](10-poisoned-source-mobile-ioc-matches-mde.kql), [14: process image](14-process-execution-mde.kql) | Use scoped Zeek pivots for network facts; endpoint execution requires EDR, not web logs. |
| Is a reported mobile CVE in the mapped device's current inventory? | For historical evidence, use timestamped MDM/MTD exports from the exposure window. | [15: Poisoned Source vulnerability inventory](15-poisoned-source-cve-inventory-mde.kql), where supported | Use inventory records from the device owner; an unreported CVE is not proof of a patch. |

For queries 00–10, the example 14- or 30-day ranges are not campaign coverage. Set approved UTC bounds in every branch and limit the tenant/device cohort. Run each network and file block of 09 or 10 separately, using only the intended campaign. Defender’s domain searches can include subdomains; the Zeek searches use exact names. Compare the observed hostname, not result totals across tools.

**Before closing:** Record the filename and Git revision, parameters, UTC window, log coverage, original record IDs, warnings, and what the evidence does or does not show.
