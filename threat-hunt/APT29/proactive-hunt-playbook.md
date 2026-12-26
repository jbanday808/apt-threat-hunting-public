# Conduct a proactive APT29 threat hunt: OSINT to leadership decision

Start with published threat intelligence, not a local alert. Pick one campaign, verify that the right logs exist, and search only authorized records. An indicator of compromise (IOC) gives you something to check; a match does not establish compromise or attribution.

**Current status:** The [public-source review](public-threat-hunt-2026-12-06.md) is complete. Internal log validation is pending. Local exposure and impact have not been assessed. The offline exercise below uses synthetic records. A separate [handset lab](beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it) verified a controlled DNS capture, manual import, and exact-match comparison, but not historical coverage or local exposure.

| Choose this route | Start here |
| --- | --- |
| **Poisoned Source: mobile web exposure** | Check whether the relevant phones and browsers were visible in DNS, proxy, per-app VPN or mobile threat defense logs. |
| **CaptiveCrunch: identity and endpoint activity** | Check Entra sign-ins and directory audit first. Use workload or endpoint records to validate a concrete lead. |
| **Crop Up: intelligence context only** | Record the reported sighting. The cited source does not provide a campaign-specific indicator set or detection. |

**What is proactive threat hunting?** Proactive threat hunting means actively searching security records for possible threats instead of waiting for an alert. For example, an analyst can review unusual sign-ins to determine whether an account may have been accessed without permission. Findings must be supported by evidence.

**What is a threat hunt hypothesis?** A hypothesis is a specific question that can be tested against evidence. For example, an analyst may ask whether a known suspicious sign-in appeared in an approved account's records. Record whether the evidence supports the question, does not support it, or is inconclusive.

**What is OSINT?** OSINT (Open-Source Intelligence) is information collected from publicly available sources. For example, a published threat report may provide indicators for a defensive search. It is not evidence that the same activity occurred in your organization.

## Quick start

**First time?** Run the [copy-and-paste offline walkthrough](#offline-practice). It uses the bundled Zeek logs, so there is no tenant setup, paid service, live capture, or contact with indicator destinations.

**Authorized hunt?** Start at Step 1. Use the [Query Desk](../../detection-engineering/APT29/queries/README.md) to select the platform and check its prerequisites.

| Step | What you should have before moving on |
| --- | --- |
| [1. Open the hunt](#1-open-a-hunt-record-and-agree-on-the-decision) | An approved scope, lead, and decision to make |
| [2. Check the indicators](#2-gather-and-preserve-the-osint-inventory) | One versioned campaign pack and its expected count |
| [3. State the hypothesis](#3-write-a-hypothesis-you-can-disprove) | A testable prediction, benign alternative, and escalation threshold |
| [4. Verify coverage](#4-set-the-utc-window-and-prove-visibility) | A known event, the dates/devices covered, and documented gaps |
| [5. Run the searches](#5-conduct-the-searches) | Original records and a second source for any claim that needs corroboration |
| [6. Decide what the evidence supports](#6-write-the-timeline-and-choose-a-disposition) | A UTC timeline and a scoped disposition |
| [7. Respond if warranted](#7-write-the-incident-response-record-and-mitigations) | An authorized response or a hunt-only closeout |
| [8. Write the report](#8-write-the-incident-or-hunt-report) | Evidence, impact, owners, and the next verification step |
| [9. Brief leadership](#9-write-and-deliver-the-powerpoint-leadership-brief) | One decision request, one decision owner, and one next update |

## 1. Open a hunt record and agree on the decision

1. Create a **hunt** record in the approved case system. Write down what prompted it, who owns it, who authorized it, and who receives an escalation. Do not assign an incident severity just because the hunt is open.
2. Record the approved tenant/workspace, sensor or network paths, device/account groups, allowed log sources, access exclusions and UTC window. Keep personal devices or content out unless explicitly authorized. Assign a source owner and an evidence-preservation deadline when logs may age out.
3. Write the decision the hunt should support. Example: “Can we validate mobile exposure, or do we need the mobile and network owners to close a visibility gap?” Set the next UTC update and the trigger for contacting the incident lead.

**Copy into your restricted case record:**

```text
Hunt ID / lead / approver:
Campaign and question:
Authorized tenant, sensors, device or account groups:
UTC event window and allowed log sources:
Exclusions and retention deadline:
Escalation contact and trigger:
Decision needed / next UTC update:
```

**Checkpoint:** You have a hunt ID, an approved scope, a named owner, and one decision to make. If there is evidence of ongoing harm, follow the approved incident process rather than waiting to finish this checklist.

## 2. Gather and preserve the OSINT inventory

1. Use the [publisher reports and indicator tables](reference/references.md#campaign-intelligence-and-actor-context), not the listed destinations. Save the report URL, observed dates, publication/update dates, retrieval time in UTC, and the publisher’s attribution confidence. A domain creation date is not necessarily an activity date.
2. Select and version **one** campaign pack. Keep domains, IPv4 addresses and file SHA-256 hashes separate. Do not treat paths, CVEs, malware names or certificate fingerprints as file hashes. Keep values defanged in shared documentation; use normalized values only in approved lookups and queries.
3. Reconcile the pack to the source and record the Git revision. From the repository root in Bash:

   ```bash
   git rev-parse HEAD
   set -o pipefail
   python3 threat-hunt/APT29/iocs/prepare.py poisoned-source --format json |
     jq -r 'group_by(.type)[] | [.[0].type,length] | @tsv'
   ```

   **What it does:** Records the repository revision, reports pipeline failures, and counts prepared indicators by type.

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

**Checkpoint:** Set thresholds before searching. An indicator hit opens a lead; corroborated unauthorized activity goes to incident response. The [ATT&CK mapping](reference/mitre-attack-mapping.md) guides evidence collection; it does not establish local tactics or actor identity.

## 4. Set the UTC window and prove visibility

1. **Pick an event window.** Start with the activity dates in the publisher’s report, then check actual retention. A 30-day December search may miss the reported mid-October Poisoned Source activity. Set the query and portal to the same UTC window. Use an inclusive start and exclusive end where supported.
2. **Confirm who and what you can see.** For mobile, verify the relevant app/device and whether its historical traffic reached a corporate resolver, proxy, per-app VPN or mobile protection service. A Windows Defender result does not cover phones. For identity, verify the directory tenant, interactive and non-interactive logs, audit records and any required workload logs.
3. **Test a known event.** Find an approved known-good event in the native source and the indexed copy. Check the event ID, event vs. ingestion time, selected sensor/tenant and required fields. For Splunk use the Zeek [coverage search](../../detection-engineering/APT29/queries/zeek-coverage.spl), for Sentinel use [Zeek 11](../../detection-engineering/APT29/queries/11-zeek-coverage.kql) or [cloud 00](../../detection-engineering/APT29/queries/00-coverage.kql), and for endpoints use the [Defender visibility check](reference/defender-advanced-hunting.md#3-prove-visibility-before-looking-for-indicators). On historic backfill, use the native timestamp if the workspace replaced its stored event timestamp; see the [query desk](../../detection-engineering/APT29/queries/README.md#2-sentinel--log-analytics-zeek-json).
4. **Record the result:** `source | sensor/tenant | covered devices/routes | UTC dates available | required fields present | known event ID | delay/gap | owner`. Record missing hashes, unsupported devices, access restrictions, late arrival, truncation or missing periods.

**Checkpoint:** Search only the parts you have verified. Report missing devices, routes, records or time windows as **inconclusive**, not as “no matches.”

## 5. Conduct the searches

### A. Poisoned Source: network and mobile first

1. Search exact names and published IPs in approved DNS or web/proxy records. For Zeek, use the [offline commands](zeek/commands.md) or [Splunk/Sentinel query desk](../../detection-engineering/APT29/queries/README.md). For covered Defender devices, [query 10](../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) has separate network and file blocks. Run one block at a time. Sentinel query 12 needs its own watchlist; a Sentinel TI or Defender indicator entry does not fill that lookup.
2. For a DNS match, record the **client, queried name, returned IP and UTC time**. Check whether that client later connected to an answer IP. Apply the DHCP, NAT, VPN or device mapping valid at that time. A DNS UID describes the connection to the resolver; it is not the web connection’s UID.
3. Use the web connection UID to check `conn` against `ssl` or `http`. Record the observed hostname and action. A shared IP does not identify the website. A certificate fingerprint links TLS evidence, not a file. Where visible, follow the HTTP response file ID to `files`; a file match does not prove execution.
4. Corroborate a credible lead with an independent source, such as mobile protection, proxy or identity records. Compare the device’s **historical** OS, browser and manufacturer patch level to vendor guidance. [Query 15](../../detection-engineering/APT29/queries/15-poisoned-source-cve-inventory-mde.kql) checks current inventory where supported; it does not establish historical exposure or exploitation. A source event and its SIEM copy are one source, not two.

### B. CaptiveCrunch: identity and endpoint first

1. Open the [identity and impact query desk](../../detection-engineering/APT29/queries/README.md#3-identity-endpoint-and-impact-queries). Run **00 → 08** to check coverage and the operation names actually recorded. Run **01 → 02** to review device-code sign-ins and registrations. Check the initiating user object ID and tenant, both original records, and whether the enrollment was approved.
2. Run **03 → 04** for app changes and workload sign-ins. Verify the affected **service-principal object ID** and the change ticket. Do not substitute an app/client ID or assume that a successful sign-in means a resource was accessed. Use the [cloud SPL pivots](../../detection-engineering/APT29/queries/cloud-pivots-spl.md) if your approved records are in Splunk.
3. Use **06 → 05** for the mapped user and mailbox. Check the original Purview records for the acting user/app, session context and Bind versus Sync. Determine disclosure separately from mailbox access.
4. For the mapped **Defender for Endpoint device ID**, use **07**, then [query 09](../../detection-engineering/APT29/queries/09-captivecrunch-ioc-matches-mde.kql) for CaptiveCrunch indicators. Run the network and file blocks separately. [Query 14](../../detection-engineering/APT29/queries/14-process-execution-mde.kql) checks the recorded process image hash; missing SHA-256 or device coverage is not evidence that a file did not run.

### Offline practice

Use **Bash, Python 3.9+ and jq 1.6+**. Bash on WSL is fine if approved. If you have not cloned the repo, follow the [setup guide](setup-guide.md#1-set-up-the-files-on-windows), then open Bash in the repository root. Run the blocks below in order in the same shell. They use only the bundled synthetic data and write to a temporary folder.

**1. Select the training logs and lookup.**

```bash
H="$PWD/threat-hunt/APT29"
LOGS="$H/zeek/synthetic"
WORK=$(mktemp -d)
START=1767268800
END=1767268805
python3 "$H/iocs/prepare.py" training --format json > "$WORK/iocs.json"
jq -r '.[].type' "$WORK/iocs.json" | sort | uniq -c
```

**What it does:** Sets the synthetic log folder and fixed time range, then prepares and counts the training indicators.

Expect one domain, one IPv4 address, and one file SHA-256. The window is **January 1, 2026, 12:00:00 inclusive to 12:00:05 exclusive UTC**. These are not campaign indicators.

**2. Verify coverage before matching.**

```bash
for log in dns conn ssl http files x509; do
  printf '%s ' "$log"
  jq -rs --argjson start "$START" --argjson end "$END" \
    'map(select(.ts >= $start and .ts < $end)) | length' "$LOGS/$log.log"
done
```

**What it does:** Counts in-window records in each synthetic Zeek log before searching for matches.

Expected: DNS **3**, connection **5**, TLS **1**, HTTP **1**, file **1**, certificate **1** (**12** records). Stop and check your folder and dates if the counts differ.

**3. Count matching fields.**

```bash
jq -c --slurpfile intel "$WORK/iocs.json" --arg sensor TRAINING_SENSOR \
  --argjson start "$START" --argjson end "$END" -f "$H/zeek/hunt.jq" \
  "$LOGS"/{dns,conn,ssl,http,files}.log > "$WORK/matches.jsonl"
jq -rs 'group_by(.field)[] | [.[0].field,length] | @tsv' "$WORK/matches.jsonl"
```

**What it does:** Searches the synthetic logs for prepared indicators, saves the results, and counts matches by field.

Expected: `conn.responder` **2**, `dns.answer` **3**, `dns.query` **2**, `files.sha256` **1**, and `ssl.sni` **1**. That is **9 field matches**, not nine visits or incidents.

**4. Verify the original evidence.**

```bash
jq -c 'select(.uid == "CTlsA01")' "$LOGS"/{conn,ssl}.log
FP=$(jq -er 'select(.uid == "CTlsA01") | .cert_chain_fps[0]' "$LOGS/ssl.log")
jq -c --arg fp "$FP" 'select(.fingerprint == $fp)' "$LOGS/x509.log"
jq -c 'select(.uid == "CHttpB01") | {host,resp_fuids}' "$LOGS/http.log"
jq -c 'select(.fuid == "FStatus01") | {fuid,sha256,seen_bytes,missing_bytes}' "$LOGS/files.log"
```

**What it does:** Uses connection, certificate, and file identifiers to link related events across local Zeek logs.

The first connection has the matching TLS hostname. The HTTP request went to a **different name on the same IP** and returned the benign file `FStatus01`. The certificate fingerprint and file SHA-256 identify different artifacts. None of this establishes execution, compromise, or local campaign exposure.

**5. Record the training outcome.** Write: “Two clients queried the training name. One connection showed the matching TLS hostname. The other HTTP request used a different hostname at the shared IP. No independent endpoint or identity evidence was part of the exercise.” Compare with the [worked report](reference/synthetic-zeek-lab-report.md). For additional formats, see the [Zeek command sheet](zeek/commands.md) or [inline KQL helper](../../detection-engineering/APT29/queries/README.md#2-sentinel--log-analytics-zeek-json). The [inline Entra correlation control](lab/) is a separate exercise; expect only **S-021 → A-087** and do not join the fixtures.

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

**Checkpoint:** Another analyst can trace each conclusion back to the original records and identify the coverage limits. See the [training example](reference/synthetic-zeek-lab-report.md) or the [separate synthetic incident example](../../incident-response/APT29/example-incident-report.md) for how the dispositions differ.

## 7. Write the incident-response record and mitigations

- **No confirmed incident:** Write a hunt closeout or handoff. Do not record containment, recovery or notifications that did not happen.
- **Corroborated unauthorized activity:** Open a restricted incident linked to the hunt. Record the affected scope, observed activity, urgent risks, unknowns, severity rationale and incident lead. Preserve originals with UTC collection times, source, hashes for exports and chain of custody. Follow the approved process for urgent containment.
- **Propose the narrowest useful control:** For mobile, verify OS/browser and manufacturer firmware and test logging coverage. For identity, evaluate device-code restrictions or account/session controls with the owner; protect emergency access and approved workflows. For apps or mailboxes, validate grants, affected resource and service impact before changes.
- **Verify and hand off:** Record `decision UTC | evidence | approver | operator | action | rollback | verified outcome`. Confirm the action stopped unauthorized activity in the applicable identity and workload logs, then check safe recovery with the service owner. Record monitoring, rollback triggers and residual risk. Legal/Privacy owns notification decisions.

Use the [seven-phase incident-response lifecycle and mitigation guide](../../incident-response/APT29/incident-response-and-mitigation.md) for the full procedure.

## 8. Write the incident or hunt report

Copy the [report template](../../templates/incident-report.md) into the approved case system. Fill it in this order:

1. **Decision:** What prompted the hunt, what did you verify, and what decision is needed now?
2. **Scope and method:** Which campaign, indicator revision, UTC dates, accounts/devices, queries and coverage checks? What was excluded or unavailable?
3. **Findings:** What happened in UTC, what source proves it, and what alternative explanation did you check? Separate access, execution and disclosure.
4. **Actions:** What was proposed, authorized, performed and verified? Do not turn a proposal into a completed action.
5. **Turnover:** Record the 5 Ws, one owner and a due time per open item, the next verification step, and when to escalate. Use the [turnover checklist](reference/hunt-validation-checklist.md#4-conducting-a-good-turnover). Have a second analyst trace the headline to the evidence before closing.

**Copy-ready public-review wording:** “Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.” Do not use this wording for a completed internal search.

## 9. Write and deliver the PowerPoint leadership brief

Use the [public-source deck](deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx) for an authorization request. Use the [training deck](deliverables/APT29_Training_Hunt_Readout.pptx) to practice presenting results. Do not present synthetic evidence as an internal finding.

| Slide | Include |
| --- | --- |
| 1. Decision | Status as of UTC and one request, such as authorizing a scoped coverage check. |
| 2. Coverage | Devices and dates reviewed, sources available, and gaps that change the conclusion. |
| 3. Evidence | Two or three timeline facts, the strongest benign alternative and what remains unknown. |
| 4. Impact and response | Verified impact and actions taken, separated from proposed controls and service tradeoffs. |
| 5. Next update | Decision owner, due time, evidence needed, and trigger for immediate escalation. |

**Briefing example for the public review:** “The public reporting gives us a mobile hunt lead. No internal logs were searched, so local exposure is not assessed. My request is to assign a mobile/network owner to confirm what we can see before we search.”

**Final check:** Match all dates, counts, status and conclusions to the report. Remove restricted identifiers and raw logs from the slides and speaker notes. Record the decision, owner and next UTC update in the case.
