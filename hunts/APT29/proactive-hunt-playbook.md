# Conduct a proactive APT29 threat hunt: OSINT to leadership decision

Use this playbook when **public reporting**, not an internal alert, prompts a search. Pick one route: **mobile web exposure** (Poisoned Source) or **cloud identity and endpoint activity** (CaptiveCrunch-informed). Use the [campaign table](README.md#current-public-source-report) if you are unsure where to start. Neither the [public-source review](public-threat-hunt-2026-12-06.md) nor the [worked network exercise](training-hunt-report.md) establishes an internal incident.

**First time through?** Use `training` in steps 4-6. You need only the repository, Bash, Python 3.9+ and `jq` for the network exercise. For an internal hunt, work in a restricted case system with read access; keep exports, private indicators and identifiers out of GitHub.

## 1. Open a hunt record and agree on the decision

1. Assign a hunt lead, source owners, escalation contact and a UTC checkpoint. Record who authorized which tenants, networks, devices, accounts, dates and data uses. Exclude personal devices or content unless expressly authorized.
2. Name the business question: **“Did monitored mobile devices contact reported delivery infrastructure, and is there independent evidence of unauthorized activity?”** Decide what finding would change a decision: check device posture, expand scope, open an incident, or close the hunt.
3. Give the record a hunt ID, not an incident severity. Record source retention and preservation deadlines immediately. If affected systems are actively at risk, use the authorized IR process; do not wait to finish a proactive checklist.

## 2. Gather and preserve the OSINT inventory

1. Go to the [original publisher reports and their IOC tables](references.md#campaign-intelligence-and-actor-context), not the listed destinations. Record publisher, report title/URL, publication/update dates, observed dates, retrieval UTC, attribution confidence, sharing restrictions, table/section and the analyst. Distinguish first observed, domain created, article published, and list retrieved.
2. Transcribe each **publicly released** indicator once per campaign and type. Preserve the defanged source value, role, parent/related host, date meaning and blanks. Classify domain, IPv4, and file SHA-256 separately. Keep descriptive paths, certificate fingerprints, malware-family names and CVEs separate from the file-hash list. Do not scrape restricted reports, download payloads, resolve names, browse suspicious sites, or submit private evidence to a reputation service.
3. Reconcile against the source, not a search engine's count. Use the existing snapshots below. Independently confirm changes if refreshing them; retain old versions, record added/retired values and explain discrepancies. Don't “fill” missing activity dates or infer that an old IP still belongs to the same operator.

   | Source and scope | Domain / IPv4 / file SHA-256 | What to do with it |
   | --- | --- | --- |
   | [Microsoft CaptiveCrunch IOC table](iocs/README.md) | 7 / 8 / 2 = **17** | Use first-seen dates and roles; a listed resolver IP is not necessarily a web server. |
   | [Sekoia Poisoned Source IOC tables](iocs/poisoned-source.md) | 6 / 3 / 9 = **18** | Include the delivery hosts documented alongside the sites; domain creation is not campaign start. See the [eight CVEs and AndroSnitch metadata guide](iocs/poisoned-source-cves.md) for a separate patch assessment. |
   | CYFIRMA Crop Up sighting | **No technical set in the cited sighting** | Intelligence context only; do not borrow indicators from either campaign. |

4. Version the input with `git rev-parse HEAD`. From the repo root, verify each **separate** list offline:

   ```bash
   set -o pipefail
   for pack in poisoned-source captivecrunch; do
     python3 hunts/APT29/iocs/prepare.py "$pack" --format json |
       jq -r 'group_by(.type)[] | [.[0].campaign,.[0].type,length] | @tsv'
   done
   ```

   The helper validates types, rejects duplicate normalized values, and preserves source/context. Stop if the output differs from the intended snapshot. **35 rows across two sources does not mean 35 sightings or all IOCs ever associated with APT29.** Storing an indicator in threat intelligence neither searches the logs nor blocks traffic.

## 3. Write a hypothesis you can disprove

Write: **“If [behavior] occurred in [approved cohort/window], then [source A] should show [specific evidence], and [independent source B] should corroborate [specific fact].”** Record at least one benign alternative and one condition that would make the question unanswerable.

| Route | Prediction | Competing explanation and decision rule |
| --- | --- | --- |
| Poisoned Source | A monitored mobile device resolved a listed name and connected with matching SNI/HTTP host. If harm occurred, mobile/EDR or identity records should show independent device-linked evidence. | Prefetch, DNS filtering, a shared IP, or the wrong device can explain the match. DNS alone is a lookup; a completed TLS handshake is not evidence that code ran. No off-network visibility means **inconclusive** for that cohort. |
| CaptiveCrunch-informed | A successful device-code sign-in outside the approved baseline is followed by a same-tenant/user registration or unauthorized resource access. Separately test unusual grants/credential changes and subsequent workload activity. | An approved Teams device enrollment or credential rotation may explain the sequence. Require native IDs, owner/change validation and independent access evidence. Don't require a network IOC to run the behavior hunt. |

Pick a threshold **before** searching: one IP or file hash opens a lead; independently corroborated unauthorized activity triggers IR. Attribution and notification are separate decisions. The [ATT&CK map](mitre-attack-mapping.md) describes hypotheses, not confirmed techniques on your devices.

## 4. Set the UTC window and prove visibility

1. Select the dates relevant to the publisher, then intersect them with actual retention. A December lookback of 30 days misses the reported mid-October discovery period. Use an inclusive start and exclusive end where supported. Record the timezone, portal time picker and query's own time filters.
2. Build a coverage sheet: `source + sensor/tenant | eligible devices/routes | UTC dates present | required fields | known-good event ID | ingestion delay/loss | gaps + owner`. Compare a known native event to the SIEM copy. Check device enrollment at event time, not just today; carrier traffic may never reach corporate Zeek.
3. Run [Zeek coverage](zeek/commands.md), [Splunk or Sentinel Zeek coverage](queries/README.md), and [cloud coverage](queries/00-coverage.kql) for the applicable route. Confirm known logins and failures, device identity mapping, source health, data permissions and hash availability. If an essential source is absent, mark the gap; do not convert it to “no hits.”
4. Exercise a positive and a negative control: the [Zeek dataset](zeek/) has a lookalike at a shared IP; the [identity test](lab/README.md) rejects the wrong tenant, actor or time. They are **different** exercises; do not link their identities or timelines.

## 5. Conduct the searches

1. **Network first, mobile route:** Follow the [full Zeek command sequence](zeek/commands.md) for native JSON, TSV or a retained PCAP. Select `poisoned-source` for that campaign. Run the same exact-name/IP/file comparisons in [Splunk or Sentinel](queries/README.md); keep matching field, time, sensor, UID/FUID and observed value. A DNS answer is not a request to the answer IP. An address match does not establish a hostname.
2. **Resolve the lead:** Group by client/time; pivot web UID from `conn` to `ssl` or `http`, TLS certificate fingerprint to `x509`, and HTTP response FUID to `files`. Map addresses using DHCP/NAT/VPN and mobile inventory at event time. Validate the original name, response/status and file completeness. A Zeek event and its indexed copy are **one** source, not two.
3. **Identity first, CaptiveCrunch route:** Follow the [query desk](queries/README.md#3-identity-endpoint-and-impact-queries). Run 00/08 → 01/02 for sign-in/registration; 03/04 for app changes and workload sign-ins; 06/05 for user sessions and mailbox impact. In Splunk use the [cloud pivots](queries/cloud-pivots-spl.md) in the same order. Check actual event labels and grant/registration owners.
4. **Endpoint and impact:** Use 07 with the mapped **MDE** device ID and run 09 **or** 10 (network and file blocks separately). Use 14 to compare a file hash to a process image, where available; use native EDR or mobile threat defense for scripts and devices the table cannot see. For Poisoned Source, query 15 and MDM help prioritize patch work, not prove exploitation. Verify mailbox access with Purview; investigate disclosure separately.
5. Save query revision, all parameters, matched field, native key, record count, distinct assets, failures, caps/truncation and the exact records used to rule in or out each lead. Preserve original exports and custody records only in the approved evidence store.

## 6. Write the timeline and choose a disposition

Use one row per observation: `event UTC | device/account scope | source + native ID | observation | hypothesis/alternative | confidence + gap`. Join by stable IDs within the correct sensor/tenant and time. Distinguish a sensor fact from an analyst inference and from a vendor's attribution.

| Evidence at hand | Write this disposition | Next action |
| --- | --- | --- |
| Required source, time period or device route missing | **Inconclusive for the missing scope** | Assign a source owner and checkpoint. |
| Validated coverage and no matching record | **No matches in the reviewed scope** | State the exact sources, dates, controls and excluded cohorts. |
| One IOC or plausible sequence without authorization/impact evidence | **Lead requiring validation**, or **explained** if independent business evidence resolves it | Preserve the native event, contrary evidence and the next check. |
| Corroborated unauthorized activity | **Escalate to incident response** | Page the duty incident lead with time, affected entities, evidence, urgency and unknowns. Do not wait for actor attribution. |

Compare your reasoning with the [completed synthetic hunt report](training-hunt-report.md). The separate [illustrative identity incident](example-incident-report.md) shows what changes when unauthorized activity actually **is** corroborated.

## 7. Write the incident-response record and mitigations

1. If there is no incident, write a **hunt closeout or handoff**; do not invent a severity, containment action or recovery. If escalation is warranted, open the restricted incident, note its parent hunt, assign an incident commander, severity rationale and next update. Use the [IR playbook](incident-response-and-mitigation.md).
2. Preserve relevant originals, hash exports, record collector/time/source, access and custody. Start a **decision log**: `decision UTC | evidence | approver | operator | affected scope | rollback | actual result`. Distinguish **proposed**, **approved**, **performed**, and **verified** actions. Urgent authorized containment need not wait for every export.
3. Choose controls tied to the finding. Mobile: verify OS/browser **and OEM firmware**, pilot patch/compliance controls and check off-network coverage. Identity: review device-code exceptions in report-only mode, test emergency access and approved workflows. App/mailbox: verify grants and scope access; remove only confirmed unauthorized changes under approval. For each action record owner, deadline, business impact, rollback and an acceptance test.
4. Verify containment in **both** identity and workload logs where applicable; session revocation is not proof every app session ended. Check eradication and staged recovery with the service owner. Set a monitoring window, consider late-arriving logs, assign residual risk and have the incident commander sign off. Legal/Privacy, not the hunt analyst, decides notifications.

## 8. Write the incident or hunt report

Make a private copy of the [report template](../../templates/incident-report.md). Fill it in this order:

1. **Header and executive summary:** case type, as-of UTC, owner, status/severity if assigned. Write three sentences: what prompted the hunt, what the evidence supports, and what decision is needed.
2. **Methods and scope:** hypothesis, campaign/IOC version, UTC range, sensor/tenant and cohorts, query revision, coverage controls and exclusions. Put detailed queries and evidence references in a restricted appendix.
3. **Timeline and findings:** ordered UTC facts with native evidence IDs. For each conclusion include contrary evidence and what would change your assessment. Count distinct devices/accounts separately from matching fields or events.
4. **Impact and response:** distinguish possible access, confirmed access, execution and disclosure. State actions actually taken and how verified; list proposals separately. Say **unknown** when the necessary telemetry is absent.
5. **Handoff and approval:** provide one owner, target date/checkpoint and acceptance test per open item. Record incident lead/business owner review, distribution and closure criteria. Have a second analyst trace the headline back to original evidence. See [training](training-hunt-report.md), [confirmed-incident format, fictional](example-incident-report.md), and [actual public-review format](public-threat-hunt-2026-12-06.md).

## 9. Write and deliver the PowerPoint leadership brief

Copy the editable [worked training PowerPoint](APT29_Training_Hunt_Readout.pptx) for a results briefing, or the [original public-source deck](APT29_Leadership_Threat_Hunt_Brief.pptx) for an authorization request. Do not present a synthetic slide as an internal result.

| Slide | What to write | Speaker notes / decision check |
| --- | --- | --- |
| 1. Decision and status | As-of UTC, business question, scope and one decision in plain language. | State whether this is intelligence, exercise, internal hunt, or confirmed incident. |
| 2. Scope and confidence | Covered cohorts and time, exclusions, evidence sources; state what is unknown. | Give denominators where known. Do not convert a coverage gap into zero affected devices. |
| 3. What happened | A short UTC timeline with the decisive observation and the strongest alternative explanation. | Put source/native evidence references in restricted notes, not raw logs or customer data on slides. |
| 4. Impact and response | Separate verified effects and actions taken from possible effects and recommended mitigations. | Explain what evidence would change severity. Include business tradeoffs and rollback for proposed changes. |
| 5. Decision, owners, next update | One explicit ask, owners, deadline and success criteria. | Agree who will report at the checkpoint and what triggers immediate escalation. |

Reconcile every number, disposition and timestamp with the report; redact identifiers from slides **and notes** for the audience. Have the hunt/incident lead approve the brief. Record the decision, owner and next UTC update in the case, then use the [turnover checklist](hunt-validation-checklist.md) for the next analyst.
