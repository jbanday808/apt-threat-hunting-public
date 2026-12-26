# Proactive Threat Hunt: Poisoned Source with Zeek

**Hunt status:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

This is the **network investigation workflow** for the real Poisoned Source hunt, based on [Sekoia’s public reporting](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits). Use it to determine what authorized network records can show about mobile exposure. It does not document local hits or a confirmed incident. The [offline Zeek lab](reference/synthetic-zeek-lab-report.md) is separate.

**What is Zeek?** Zeek is a network analysis tool that turns packet traffic into readable connection and protocol records. For example, an analyst can review which recorded hostnames a computer looked up. Network records alone do not prove that malware ran.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## 1. Open the hunt and select the campaign

**Question:** Did a monitored phone or tablet contact published Poisoned Source infrastructure during the reported period, and is there independent evidence of unauthorized activity?

1. Open a hunt record. Name the hunt lead, Mobile/Endpoint and Network source owners, Identity contact, and the next UTC update.
2. Record the approved devices, apps, sensors, tenant and exact UTC dates. Start with the reported mid-October 2026 activity and intersect it with verified retention. Do not assume a recent lookback covers those dates.
3. Use the [Poisoned Source indicator pack](iocs/poisoned-source.md): **6 domains, 3 IPv4 addresses and 9 file SHA-256 hashes**. Keep it separate from CaptiveCrunch. Crop Up is public context only. Record the Git revision; do not visit, resolve, or probe listed destinations.

**Output:** Approved scope, one versioned campaign pack, and the decision the hunt should support.

## 2. Prove that the sensor could see the traffic

1. Check the DNS and web paths used by the device **at the time**: corporate resolver, secure web gateway, mobile threat defense, or managed/per-app VPN. A phone on cellular may bypass the corporate resolver and Zeek sensor. A per-app VPN only covers traffic routed through it.
2. Identify the Zeek sensor and log rotation for that route. Check whether `dns.log`, `conn.log` and `ssl.log` or `http.log` exist for the dates. File and certificate logs are useful only where visible and collected.
3. Trace one known event for the approved app or device from the original record to the search platform. Verify time parsing and ingestion delay separately. NAT, VPN egress, shared resolvers and encrypted traffic can limit what the sensor can identify.
4. Record which devices, apps and dates were covered. If the route was not observed, say **inconclusive for that route**. Continue only where coverage was established.

**Output:** Sensor, source, covered route/device group, UTC dates, known-event reference, and gaps with named owners.

## 3. Search retained logs

| Where you have approved data | Run in this order |
| --- | --- |
| **Splunk** with Zeek JSON | [Coverage](../../detection-engineering/APT29/queries/zeek-coverage.spl) → [IOC matches](../../detection-engineering/APT29/queries/zeek-ioc-matches.spl) → [evidence pivot](../../detection-engineering/APT29/queries/zeek-evidence-pivot.spl). Set the approved index, sensor, UTC range and `campaign="poisoned-source"`. Check the lookup and search warnings. |
| **Sentinel** with mapped Zeek data | [11: coverage](../../detection-engineering/APT29/queries/11-zeek-coverage.kql) → [12: IOC matches](../../detection-engineering/APT29/queries/12-zeek-ioc-matches.kql) → [13: evidence pivot](../../detection-engineering/APT29/queries/13-zeek-evidence-pivot.kql). Set `Start`, `End`, `ScopeSensor` and, for 12, `Campaign`. Verify the dedicated watchlist; threat intelligence intake does not fill it. |
| **Authorized Zeek exports**, offline | Follow the [Zeek command sheet](zeek/commands.md). Replace the training folder, sensor, and dates with the approved case values. Set `CAMPAIGN=poisoned-source`. Keep exports and results out of GitHub. |

See the [Query Desk](../../detection-engineering/APT29/queries/README.md) for setup and parameters. Domain, address and file-hash matches are separate. A row is a matching **field**, not necessarily a unique event or affected device.

**Output per lead:** Original record ID, UTC time, sensor/tenant, observed value, indicator type, client attribution if known, and collection limits.

## 4. Follow the connection and check the original events

1. **DNS → connection:** Read the queried name, answer, client and UTC time from `dns.log`. In `conn.log`, check whether the same mapped client connected to a returned address in a justified time window. The DNS UID identifies the resolver exchange; use the separate web connection’s UID to follow web evidence. Confirm DHCP/NAT/VPN mapping at event time.
2. **Connection → hostname:** Look for the same web UID in `ssl.log` or `http.log`. Record TLS server name or HTTP host where visible, and note the action and connection/request outcome. A shared IP is not proof of the named service. An established TLS handshake does not identify a decrypted URL or prove exploitation.
3. **Certificate or file, if visible:** Follow a certificate fingerprint to `x509.log`; follow an HTTP response file ID to `files.log`. Do not compare the certificate fingerprint with a file SHA-256. A matching file hash does not prove execution, and missing hashes are a visibility limit.
4. **Challenge the result:** Consider DNS prefetch, a blocked request, benign traffic on shared infrastructure, or the wrong device. Compare with an independent source where possible. A Zeek event and its Splunk copy are the same evidence.

**Output:** A short UTC timeline that separates lookup, connection, hostname, file observations and unresolved questions.

## 5. Corroborate with mobile, endpoint or identity evidence

1. Compare the device’s dated OS, browser and manufacturer patch level with [vendor fixes](iocs/poisoned-source-cves.md). A vulnerable build plus a hostname match still does not establish exploitation.
2. For a credible mapped lead, check approved mobile-protection, endpoint, sign-in and workload records. Verify the device/session relationship and exactly what was accessed. A new IP or missing fresh MFA prompt alone does not prove session theft.
3. If the authorized Defender data supports it, run the network and file blocks of [query 10](../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) separately. Do not infer handset coverage from results for a Windows endpoint. Use [mobile telemetry guidance](reference/telemetry-and-log-sources.md#poisoned-source-mobile-exposure-first) for unmonitored paths.

**Output:** Corroborating record references, the strongest benign explanation, the patch evidence date, and unresolved evidence.

## 6. Record the decision and hand off

| What you know | What to write |
| --- | --- |
| No internal search has been performed | **Not assessed**. This is the current report status. |
| Required route, dates or data are missing | **Inconclusive for that scope**. Assign a source owner and a check time. |
| No hits after coverage is established | **No matches in the records reviewed**. State dates, sources and exclusions. |
| A match needs validation | **Exposure lead**, not a confirmed incident. Preserve the source event and assign the next check. |
| Independent evidence supports unauthorized activity | Escalate through the [incident response playbook](../../incident-response/APT29/incident-response-and-mitigation.md); do not wait for actor attribution. |

**Handoff:** Record the UTC window, coverage gaps, source IDs, what the evidence supports, who owns the next action, and when to escalate. Use the [turnover checklist](reference/hunt-validation-checklist.md#4-conducting-a-good-turnover). Keep internal evidence in the approved case system, not GitHub.

[Full public-source report](public-threat-hunt-2026-12-06.md) · [Proactive hunt playbook](proactive-hunt-playbook.md) · [Public-source leadership brief](deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx)
