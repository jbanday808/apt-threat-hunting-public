# Query desk: where to run each search

Run one search at a time, in an approved scope. Save its filename, Git revision, parameter values, UTC window, original record IDs, and any warnings in the case. **Sentinel KQL and Defender Advanced Hunting KQL are different data environments.** The new Zeek queries do not assume that installing either product creates a Zeek table.

## 1. Splunk: Zeek JSON

1. In Search & Reporting select the authorized index and sensor. The three SPL files assume one native JSON object per `_raw`, one sensor per Splunk `host`, and sourcetypes `zeek:dns`, `zeek:conn`, `zeek:ssl`, `zeek:http`, `zeek:files`, `zeek:x509`. Map your actual labels before searching. Splunk metadata `host` is **not** HTTP `host`; the queries extract the latter and literal dotted keys from `_raw`. Requires SPL1 [JSON evaluation functions](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.1/evaluation-functions/json-functions).
2. To practice, use an approved **test** index only. The six [fixture files](../zeek/synthetic/) are JSON Lines; map `ts` (fractional Unix seconds) to `_time`, assign `TRAINING_SENSOR` and the matching sourcetype to each file. If you cannot ingest in a lab, use the [offline exercise](../zeek/commands.md) instead. Production searches need existing, authorized sensor data, not these fixture records.
3. Generate the CSV using [Zeek commands step 1](../zeek/commands.md). Have the Splunk lookup owner make that file readable to the hunting app as `apt29_hunt_iocs.csv`. This is a lookup, **not** an alert or a block. Check the lookup separately before interpreting an empty search:

   ```spl
   | inputlookup apt29_hunt_iocs.csv
   | stats count by campaign type
   ```

4. Replace `YOUR_ZEEK_INDEX` and `TRAINING_SENSOR` in every SPL file. Set a bounded time picker. For the fixture, append `earliest=1767268800 latest=1767268805` to the **base search line**, not after a pipe. For a live hunt use the approved event-time window and change `campaign="training"` to the loaded pack name. Do not mix packs to increase hit counts.
5. Run [coverage](zeek-coverage.spl), [typed IOC matches](zeek-ioc-matches.spl), then [evidence pivot](zeek-evidence-pivot.spl). In the pivot, set one of `wanted_uid`, `wanted_fuid`, or `wanted_fp` and clear the others. Open `_raw` to get the next identifier. Check search-job warnings (including truncated `mvexpand` results). Verify at least one original event before treating a zero as meaningful.

## 2. Sentinel / Log Analytics: Zeek JSON

**No-ingestion practice:** From the repo root, run `python3 hunts/APT29/lab/zeek_kql.py 12` and paste the printed query into a KQL editor. Use `11` for coverage or `13` for the UID pivot. These standalone queries use inline data, no watchlist, connector, tenant logs, or network calls. Inline records have no real ingestion-delay measurement.

**Authorized workspace path:**

1. In **Logs**, inspect the actual table (`Zeek_CL | getschema` if that is its name) and fetch a known record in the approved time range. The example contract is `TimeGenerated:datetime` = **Zeek event time**, `Sensor:string` = stable sensor label, `LogType:string` = `dns|conn|ssl|http|files|x509`, `Event:dynamic` = native JSON object. If a connector uses separate tables, suffixed columns, a raw string or a wrapper, project these four fields in each query's source first (e.g., `Event=parse_json(RawMessage)` for a native JSON string). Do not use ingestion time as a substitute for event time; fix the mapping and align the portal time picker.
2. In an approved workspace have the watchlist owner import the generated CSV as alias `apt29_hunt_iocs`, with `indicator` as SearchKey. This is a separate provisioning action, not part of the read-only searches. The expected columns are `campaign,type,indicator,context,source_url`. A STIX/TI import is **not** this watchlist. Verify it returns the correct counts:

   ```kusto
   _GetWatchlist('apt29_hunt_iocs')
   | summarize Rows=count() by tostring(campaign), IocType=tostring(type)
   ```

3. Set `Start` (inclusive), `End` (exclusive) and `ScopeSensor` in **each** file; also set `Campaign` in 12. Execute [11: coverage](11-zeek-coverage.kql), [12: typed IOC matches](12-zeek-ioc-matches.kql), and [13: evidence pivot](13-zeek-evidence-pivot.kql). Retain `Event`/native IDs for supporting records. For TLS select the connection UID, copy `cert_chain_fps[0]`, clear `WantedUid` and set `WantedFingerprint`; use `resp_fuids` and `WantedFuid` for an HTTP file. Expand the window for a deduplicated certificate only within scope.

**Checkpoint across engines:** Training coverage is **12 records** across six streams; the IOC search returns **9 field matches**, not 9 events or incidents. By field: `dns.query` 2, `dns.answer` 3, `conn.responder` 2, `ssl.sni` 1, `files.sha256` 1, `http.host` 0. `CTlsA01` returns exactly `conn` and `ssl`; its leaf fingerprint returns `x509`. `CHttpB01` leads to `FStatus01`. A real campaign pack against the training events yields zero matches. If outputs disagree, stop and check raw field mapping, clock, list selection, extraction and truncation.

## 3. Identity, endpoint and impact queries

| Question and order | Sentinel / Log Analytics | Microsoft Defender XDR | Splunk with the corresponding data |
| --- | --- | --- | --- |
| Did relevant sources and operation names exist? | [00: coverage](00-coverage.kql), [08: operation inventory](08-audit-operation-inventory.kql) | Check device onboarding, event and hash availability in the [Defender walkthrough](../defender-advanced-hunting.md). | [Cloud search preparation](cloud-pivots-spl.md) |
| Did a successful device-code sign-in precede a registration by the same tenant/user? | [01: sign-ins](01-device-code-signins.kql), [02: registration](02-device-registration-correlation.kql); [synthetic control](../lab/README.md) | Use Entra native records to verify authentication. | [Device-code search](device-code-signins.spl), then [registration pivot](cloud-pivots-spl.md#2-check-for-a-subsequent-device-registration) |
| Were app permissions or credentials changed, and did the affected principal sign in? | [03: app changes](03-application-changes.kql), [04: workload sign-ins](04-workload-signins.kql) | Validate approval and enterprise-app object ID with the app owner. | [App and workload pivots](cloud-pivots-spl.md#3-review-app-changes-and-workload-sign-ins) |
| Which sessions and mailbox actions are documented? | [06: user/session](06-user-session-pivot.kql), [05: mailbox audit](05-mailbox-access.kql) | Verify session and Bind/Sync details in native Purview. | [User and mailbox pivots](cloud-pivots-spl.md#4-check-user-sessions-and-mailbox-impact) |
| Did a mapped endpoint contact a destination, receive a file or run it? | Use Defender queries here only if the matching XDR tables are connected. | [07: device network](07-endpoint-network-mde.kql), **one** of [09: CaptiveCrunch](09-captivecrunch-ioc-matches-mde.kql) / [10: Poisoned Source](10-poisoned-source-mobile-ioc-matches-mde.kql), [14: process image](14-process-execution-mde.kql) | Use scoped Zeek pivots for network facts; endpoint execution requires EDR, not web logs. |
| Is a reported mobile CVE in the mapped device's current inventory? | For historical evidence, use timestamped MDM/MTD exports from the exposure window. | [15: Poisoned Source vulnerability inventory](15-poisoned-source-cve-inventory-mde.kql), where supported | Use inventory records from the device owner; an unreported CVE is not proof of a patch. |

For 00-10, the original 14/30-day defaults are examples, not campaign coverage. Replace rolling filters with the approved explicit bounds in **every branch**, and constrain tenant/cohort in the source workspace or query. Run the network and file blocks of 09/10 **separately**. The pre-existing Defender domain searches intentionally include children of published domains; Zeek lookup searches default to **exact hosts**. Inspect the observed FQDN rather than comparing raw totals across products.
