# Poisoned Source: proactive APT29 threat hunt

**Hunt status:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

This walkthrough uses [Sekoia’s published Poisoned Source investigation](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) and the [December 6, 2026 public-source hunt report](public-threat-hunt-2026-12-06.md). The filename is retained so existing links still work. The [synthetic Zeek exercise](reference/synthetic-zeek-lab-report.md) is separate and is not evidence for this hunt.

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## What the public review established

| When | Public evidence or documented action | What it does not establish |
| --- | --- | --- |
| **Mid-October 2026** | Sekoia identified a campaign involving compromised or lookalike websites targeting mobile users. | No organization’s local device exposure follows from that observation alone. |
| **November 4, 2026** | Sekoia published its investigation and assessed the APT29 link with moderate-to-high confidence. The [public IOC tables](iocs/poisoned-source.md) support a pack of **18 distinct indicators**: 6 domains, 3 IPv4 addresses and 9 file SHA-256 hashes. | The attribution is Sekoia’s assessment. The indicators are not local sightings and are not a universal APT29 list. |
| **December 6, 2026 (UTC)** | The Cyber Threat Hunter completed the public-source review. The maintainer reported entering the 18 indicators in Sentinel threat intelligence through Defender’s Intel explorer. | The saved entries were not independently verified in the report. Intake does not search logs, generate a local match, or establish that blocking was enabled. |

**Decision requested:** Assign Mobile/Endpoint Security and Network Security to verify what they can see during the reported period. Ask Identity to support validation of credible device-linked leads. Keep Microsoft’s CaptiveCrunch and CYFIRMA’s Crop Up sighting separate.

## Run the internal hunt when authorized

For network evidence, use the [step-by-step proactive Zeek workflow](zeek-lab-report.md).

### 1. Record the question and scope

**Question:** Did an authorized, monitored phone or tablet contact a published Poisoned Source destination, and is there independent evidence of unauthorized device or account activity?

Create a hunt record and name the decision owner. Record the authorized tenants, devices, apps, network paths, allowed sources, exact UTC dates and escalation contact. Start with the reported mid-October activity and actual retention, not the default 30-day filter. Do not assume personal devices are in scope.

**Stop if:** the authorization or the population to be searched is unclear.

### 2. Choose and verify the indicator pack

Use only the [Poisoned Source pack](iocs/poisoned-source-iocs.csv). In Bash from the repository root, verify the snapshot without contacting the listed infrastructure:

```bash
git rev-parse HEAD
set -o pipefail
python3 threat-hunt/APT29/iocs/prepare.py poisoned-source --format json |
  jq -r 'group_by(.type)[] | [.[0].type,length] | @tsv'
```

**What it does:** Records the repository revision and counts prepared indicators by type without contacting any listed indicator.

Expect **6 domain, 3 IPv4 and 9 SHA-256** entries. If the count differs, reconcile it with the source and snapshot. Keep the source URL, observation dates and Git revision in the approved case. Never browse, resolve or probe a destination to test an indicator.

### 3. Check coverage before searching

| Start with | Verify before interpreting a result |
| --- | --- |
| DNS or Zeek | The resolver or sensor saw the relevant app/device on the approved dates. A shared resolver alone may not identify the client. |
| Proxy, mobile protection or per-app VPN | The relevant browser or app used that path, and the service retained original events. Cellular or home Wi-Fi traffic may be outside corporate visibility. |
| Mobile device management | You have a stable device identifier and dated model/OS/browser evidence, not just today’s enrollment. |
| Endpoint and identity | The device was reporting, the required tables or sign-in logs contain its records, and you can link the activity to the right device/account. |

Trace one known event from its original source to the platform you will search. Save the source, device group, UTC dates, native event ID and limitations. Follow the [mobile telemetry checklist](reference/telemetry-and-log-sources.md#poisoned-source-mobile-exposure-first).

**Stop if:** an essential source or period is missing. Record which part of the hunt is **inconclusive** and assign an owner. Continue only where coverage is established.

### 4. Search first for web exposure

1. Use the [Query Desk](../../detection-engineering/APT29/queries/README.md) to choose your platform. For covered Zeek data, run the coverage query, the typed IOC search, then the evidence pivot. In Sentinel, the Zeek IOC query requires its own watchlist; threat intelligence intake does not populate it.
2. In Defender, use [query 10](../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) only where the required data is available. Run its network and file blocks separately. Set the approved time and device scope in both. Mobile browser activity may not produce a recorded endpoint file hash.
3. For each hit, record the original event ID, event time, sensor or tenant, device mapping, field that matched, and action. Keep a DNS lookup, a blocked request, and an observed allowed connection separate. Check the hostname and client identity before treating a shared IP as a lead.

**Checkpoint:** Confirm that the match occurred in the intended scope and that it came from the right campaign pack. A DNS lookup is not a visit. A recorded visit is not proof that a vulnerability was used.

### 5. Check the device and account independently

1. Compare the device’s historical OS/browser build and manufacturer patch level with the [patch-triage guide](iocs/poisoned-source-cves.md). Current inventory does not establish patch status on the event date.
2. For a credible device-linked lead, review approved mobile or endpoint records, then check the mapped user’s native sign-in and relevant workload records. Verify session/device context and what the account actually accessed. A changed IP or no fresh MFA prompt can have a legitimate explanation; neither alone establishes session theft.
3. Record the strongest benign explanation and the evidence that supports or contradicts it. A sensor event and its indexed copy are one source, not independent corroboration. A file hash match alone does not establish execution or disclosure.

### 6. Write the disposition and hand off

| Evidence available | What to report |
| --- | --- |
| No approved internal log search performed | **Not assessed**. This is the current status. |
| Missing dates, fields or relevant mobile routes | **Inconclusive** for the missing scope; name the owner and next check. |
| Verified coverage and no hits | **No matches in the records reviewed**; state the exact dates, devices and exclusions. |
| One credible hit without independent confirmation | **Lead requiring validation**; preserve the source record and assign the next check. |
| Independent evidence corroborates unauthorized activity | **Escalate to incident response** under the [approved playbook](../../incident-response/APT29/incident-response-and-mitigation.md). Do not wait for actor attribution. |

For turnover, record **who** owns the next check; **what** was observed and what remains unknown; **when** it occurred and when to update; **where** it was observed, including the source references; and **why** the result matters or warrants escalation. Use the [5 Ws and handoff template](reference/hunt-validation-checklist.md#the-5-ws-of-threat-hunt-turnover). Keep raw logs and private identifiers out of GitHub.

## Leadership update

> The public-source review is complete. Sekoia’s Poisoned Source reporting supplies a mobile exposure lead, but no internal logs were searched for this report. The next decision is to authorize a scoped coverage check and name a mobile/network owner. Local exposure and impact remain unassessed.

[Full public-source report](public-threat-hunt-2026-12-06.md) · [Public-source leadership briefing (PowerPoint)](deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx)
