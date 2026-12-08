# Conduct a proactive APT29 threat hunt: OSINT to leadership decision

Start with published threat intelligence, not a local alert. Pick one campaign, verify that the right logs exist, and search only authorized records. An indicator of compromise (IOC) gives you something to check; a match does not establish compromise or attribution.

**Current status:** The [public-source review](public-threat-hunt-2026-12-06.md) is complete. Internal log validation is pending. Local exposure and impact have not been assessed. The exercise below uses synthetic records, not local evidence.

| Choose this route | Start here |
| --- | --- |
| **Poisoned Source: mobile web exposure** | Check whether the relevant phones and browsers were visible in DNS, proxy, per-app VPN or mobile threat defense logs. |
| **CaptiveCrunch: identity and endpoint activity** | Check Entra sign-ins and directory audit first. Use workload or endpoint records to validate a concrete lead. |
| **Crop Up: intelligence context only** | Record the reported sighting. The cited source does not provide a campaign-specific indicator set or detection. |

**Want to practice first?** Go to [Offline practice](#offline-practice) under Step 5. No tenant, paid service, or live packet capture is required.

## 1. Open a hunt record and agree on the decision

1. Create a **hunt** record in the approved case system. Write down what prompted it, who owns it, who authorized it, and who receives an escalation. Do not assign an incident severity just because the hunt is open.
2. Record the approved tenant/workspace, sensor or network paths, device/account groups, allowed log sources, access exclusions and UTC window. Keep personal devices or content out unless explicitly authorized. Assign a source owner and an evidence-preservation deadline when logs may age out.
3. Write the decision the hunt should support. Example: “Can we validate mobile exposure, or do we need the mobile and network owners to close a visibility gap?” Set the next UTC update and the trigger for contacting the incident lead.

**Checkpoint:** You have a hunt ID, an approved scope, a named owner, and one decision to make. If there is evidence of ongoing harm, follow the approved incident process rather than waiting to finish this checklist.

## 2. Gather and preserve the OSINT inventory

1. Use the [publisher reports and indicator tables](references.md#campaign-intelligence-and-actor-context), not the listed destinations. Save the report URL, observed dates, publication/update dates, retrieval time in UTC, and the publisher’s attribution confidence. A domain creation date is not necessarily an activity date.
2. Select and version **one** campaign pack. Keep domains, IPv4 addresses and file SHA-256 hashes separate. Do not treat paths, CVEs, malware names or certificate fingerprints as file hashes. Keep values defanged in shared documentation; use normalized values only in approved lookups and queries.
3. Reconcile the pack to the source and record the Git revision. From the repository root in Bash:

   ```bash
   git rev-parse HEAD
   set -o pipefail
   python3 hunts/APT29/iocs/prepare.py poisoned-source --format json |
     jq -r 'group_by(.type)[] | [.[0].type,length] | @tsv'
   ```

   Substitute `captivecrunch` for the other route or `training` for the lab. The helper validates values and rejects duplicates.

   | Pack | Domains | IPv4 | File SHA-256 | Total |
   | --- | ---: | ---: | ---: | ---: |
   | [Poisoned Source](iocs/poisoned-source.md) | 6 | 3 | 9 | 18 |
   | [CaptiveCrunch](iocs/README.md) | 7 | 8 | 2 | 17 |
   | [Training](zeek/synthetic/training-iocs.csv) | 1 | 1 | 1 | 3 |

**Checkpoint:** The pack and counts agree with the intended snapshot. Stop and reconcile a mismatch. Indicator intake is not a search, an alert, or a block. Do not browse, resolve, or probe listed infrastructure, download payloads, or upload private evidence to a public reputation service.

## 3. Write a hypothesis you can disprove

Write: **“If [activity] happened in [approved group and dates], [source A] should show [fact], and [source B] may independently corroborate [different fact].”** Write down one benign explanation and one gap that would prevent a conclusion.

| Route | Example hypothesis | Check before escalating |
| --- | --- | --- |
| **Poisoned Source** | A monitored phone looked up or contacted a published destination. A proxy request or TLS hostname may support exposure; look for independent endpoint, mobile or identity evidence of unauthorized activity. | DNS prefetch, filtering or a shared IP can explain a match. No off-network records means that route is unassessed. |
| **CaptiveCrunch** | An unusual device-code sign-in was followed by a registration for the same tenant and user, or by unauthorized resource access. Separately check an app change and later activity for the affected workload. | An approved enrollment or credential rotation can explain the sequence. Confirm the owner, native identifiers and what the session actually accessed. |

**Checkpoint:** Set thresholds before searching. An indicator hit opens a lead; corroborated unauthorized activity goes to incident response. The [ATT&CK mapping](mitre-attack-mapping.md) guides evidence collection; it does not establish local tactics or actor identity.

## 4. Set the UTC window and prove visibility

1. **Pick an event window.** Start with the activity dates in the publisher’s report, then check actual retention. A 30-day December search may miss the reported mid-October Poisoned Source activity. Set the query and portal to the same UTC window. Use an inclusive start and exclusive end where supported.
2. **Confirm who and what you can see.** For mobile, verify the relevant app/device and whether its historical traffic reached a corporate resolver, proxy, per-app VPN or mobile protection service. A Windows Defender result does not cover phones. For identity, verify the directory tenant, interactive and non-interactive logs, audit records and any required workload logs.
3. **Test a known event.** Find an approved known-good event in the native source and the indexed copy. Check the event ID, event vs. ingestion time, selected sensor/tenant and required fields. For Splunk use the Zeek [coverage search](queries/zeek-coverage.spl), for Sentinel use [Zeek 11](queries/11-zeek-coverage.kql) or [cloud 00](queries/00-coverage.kql), and for endpoints use the [Defender visibility check](defender-advanced-hunting.md#3-prove-visibility-before-looking-for-indicators). On historic backfill, use the native timestamp if the workspace replaced its stored event timestamp; see the [query desk](queries/README.md#2-sentinel--log-analytics-zeek-json).
4. **Record the result:** `source | sensor/tenant | covered devices/routes | UTC dates available | required fields present | known event ID | delay/gap | owner`. Record missing hashes, unsupported devices, access restrictions, late arrival, truncation or missing periods.

**Checkpoint:** Search only the parts you have verified. Report missing devices, routes, records or time windows as **inconclusive**, not as “no matches.”

## 5. Conduct the searches

### A. Poisoned Source: network and mobile first

1. Search exact names and published IPs in approved DNS or web/proxy records. For Zeek, use the [offline commands](zeek/commands.md) or [Splunk/Sentinel query desk](queries/README.md). For covered Defender devices, [query 10](queries/10-poisoned-source-mobile-ioc-matches-mde.kql) has separate network and file blocks. Run one block at a time. Sentinel query 12 needs its own watchlist; a Sentinel TI or Defender indicator entry does not fill that lookup.
2. For a DNS match, record the **client, queried name, returned IP and UTC time**. Check whether that client later connected to an answer IP. Apply the DHCP, NAT, VPN or device mapping valid at that time. A DNS UID describes the connection to the resolver; it is not the web connection’s UID.
3. Use the web connection UID to check `conn` against `ssl` or `http`. Record the observed hostname and action. A shared IP does not identify the website. A certificate fingerprint links TLS evidence, not a file. Where visible, follow the HTTP response file ID to `files`; a file match does not prove execution.
4. Corroborate a credible lead with an independent source, such as mobile protection, proxy or identity records. Compare the device’s **historical** OS, browser and manufacturer patch level to vendor guidance. [Query 15](queries/15-poisoned-source-cve-inventory-mde.kql) checks current inventory where supported; it does not establish historical exposure or exploitation. A source event and its SIEM copy are one source, not two.

### B. CaptiveCrunch: identity and endpoint first

1. Open the [identity and impact query desk](queries/README.md#3-identity-endpoint-and-impact-queries). Run **00 → 08** to check coverage and the operation names actually recorded. Run **01 → 02** to review device-code sign-ins and registrations. Check the initiating user object ID and tenant, both original records, and whether the enrollment was approved.
2. Run **03 → 04** for app changes and workload sign-ins. Verify the affected **service-principal object ID** and the change ticket. Do not substitute an app/client ID or assume that a successful sign-in means a resource was accessed. Use the [cloud SPL pivots](queries/cloud-pivots-spl.md) if your approved records are in Splunk.
3. Use **06 → 05** for the mapped user and mailbox. Check the original Purview records for the acting user/app, session context and Bind versus Sync. Determine disclosure separately from mailbox access.
4. For the mapped **Defender for Endpoint device ID**, use **07**, then [query 09](queries/09-captivecrunch-ioc-matches-mde.kql) for CaptiveCrunch indicators. Run the network and file blocks separately. [Query 14](queries/14-process-execution-mde.kql) checks the recorded process image hash; missing SHA-256 or device coverage is not evidence that a file did not run.

### Offline practice

1. Open the [Zeek command sheet](zeek/commands.md) and run its first four steps in order, from the repo root in Bash with Python and `jq`. Keep `CAMPAIGN=training`, `TRAINING_SENSOR` and the supplied five-second date window. No network capture or IOC destination is needed.
2. **Coverage:** Confirm **12 source records across six log types**. **Matches:** Confirm **9 matching fields**, not nine visits or incidents.
3. **Pivot:** Follow `CTlsA01` to its connection and TLS records, then use the certificate fingerprint for `x509`. Follow `CHttpB01` to the different HTTP hostname and `FStatus01`. Compare your conclusion with the [worked training report](training-hunt-report.md).
4. To practice without ingesting data, use the [inline Zeek KQL helper](queries/README.md#2-sentinel--log-analytics-zeek-json). To practice identity separately, run the [inline Entra correlation control](lab/); expect just **S-021 → A-087**. Do not join the two fixtures.

**Checkpoint:** Save the query revision, parameters, UTC window, original IDs, matched field, warnings, counts and verified scope in the approved case system. Count **fields**, **unique events** and **distinct assets** separately.

## 6. Write the timeline and choose a disposition

1. Add one row per observed event: `UTC | device/account | source + native event ID | observed fact | alternative or gap`.
2. Link records with stable IDs in the correct tenant/sensor and event window. Record any evidence that contradicts the lead. Keep observations, interpretation and publisher attribution separate.
3. Use the narrowest conclusion the evidence supports:

   | What you know | Disposition | Next step |
   | --- | --- | --- |
   | No approved local search performed | **Not assessed** | Assign scope, owner and authorization for validation. |
   | Essential logs, dates or devices missing | **Inconclusive for that scope** | Assign a source owner and retest checkpoint. |
   | Verified coverage, no matches | **No matches in the records reviewed** | Document dates, groups, sources and exclusions. |
   | A match or sequence needs confirmation | **Lead requiring validation** | Check the original event and a second source; record the next action. |
   | Business evidence explains the activity | **Explained** | Record the owner’s evidence and why it resolves the lead. |
   | Unauthorized activity is corroborated | **Escalate to incident response** | Notify the incident lead under the approved playbook; do not wait for attribution. |

**Checkpoint:** Another analyst can trace each conclusion back to the original records and identify the coverage limits. See the [training example](training-hunt-report.md) or the [separate synthetic incident example](example-incident-report.md) for how the dispositions differ.

## 7. Write the incident-response record and mitigations

- **No confirmed incident:** Write a hunt closeout or handoff. Do not record containment, recovery or notifications that did not happen.
- **Corroborated unauthorized activity:** Open a restricted incident linked to the hunt. Record the affected scope, observed activity, urgent risks, unknowns, severity rationale and incident lead. Preserve originals with UTC collection times, source, hashes for exports and chain of custody. Follow the approved process for urgent containment.
- **Propose the narrowest useful control:** For mobile, verify OS/browser and manufacturer firmware and test logging coverage. For identity, evaluate device-code restrictions or account/session controls with the owner; protect emergency access and approved workflows. For apps or mailboxes, validate grants, affected resource and service impact before changes.
- **Verify and hand off:** Record `decision UTC | evidence | approver | operator | action | rollback | verified outcome`. Confirm the action stopped unauthorized activity in the applicable identity and workload logs, then check safe recovery with the service owner. Record monitoring, rollback triggers and residual risk. Legal/Privacy owns notification decisions.

Use the [seven-phase incident-response lifecycle and mitigation guide](incident-response-and-mitigation.md) for the full procedure.

## 8. Write the incident or hunt report

Copy the [report template](../../templates/incident-report.md) into the approved case system. Fill it in this order:

1. **Decision:** What prompted the hunt, what did you verify, and what decision is needed now?
2. **Scope and method:** Which campaign, indicator revision, UTC dates, accounts/devices, queries and coverage checks? What was excluded or unavailable?
3. **Findings:** What happened in UTC, what source proves it, and what alternative explanation did you check? Separate access, execution and disclosure.
4. **Actions:** What was proposed, authorized, performed and verified? Do not turn a proposal into a completed action.
5. **Turnover:** Record the 5 Ws, one owner and a due time per open item, the next verification step, and when to escalate. Use the [turnover checklist](hunt-validation-checklist.md#4-conducting-a-good-turnover). Have a second analyst trace the headline to the evidence before closing.

**Copy-ready public-review wording:** “Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.” Do not use this wording for a completed internal search.

## 9. Write and deliver the PowerPoint leadership brief

Use the [public-source deck](APT29_Leadership_Threat_Hunt_Brief.pptx) for an authorization request. Use the [training deck](APT29_Training_Hunt_Readout.pptx) to practice presenting results. Do not present synthetic evidence as an internal finding.

| Slide | Include |
| --- | --- |
| 1. Decision | Status as of UTC and one request, such as authorizing a scoped coverage check. |
| 2. Coverage | Devices and dates reviewed, sources available, and gaps that change the conclusion. |
| 3. Evidence | Two or three timeline facts, the strongest benign alternative and what remains unknown. |
| 4. Impact and response | Verified impact and actions taken, separated from proposed controls and service tradeoffs. |
| 5. Next update | Decision owner, due time, evidence needed, and trigger for immediate escalation. |

**Final check:** Match all dates, counts, status and conclusions to the report. Remove restricted identifiers and raw logs from the slides and speaker notes. Record the decision, owner and next UTC update in the case.
