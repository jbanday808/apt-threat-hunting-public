# Incident report: [title]

Copy the [blank template](#blank-template) into your approved case system. Use it to write either a hunt report or an incident report. A public-source lead or unverified match is **not** a confirmed incident; leave incident severity **not assigned** unless the incident lead assigns it.

[Jump to the completed APT29 public-source example](#complete-example-apt29-informed-incident-report) · [TheHive-style summary](#current-thehive-style-ir-summary-december-2026)

## How to fill out the report

| Step | What to enter | Check before moving on |
| --- | --- | --- |
| **1. Set the record type and status** | Case ID, hunt or incident, owner, report time (UTC), current disposition, next update. For an incident, include the incident lead and assigned severity. | Do not create an incident ID, severity, or containment status for a public-source review. |
| **2. Write a short executive summary** | State the trigger, the strongest verified fact, what remains unknown, and one decision you need. | Can a reader tell a published claim from a finding in your own records? |
| **3. Build the UTC timeline** | Record one observation per row. Include the event time, source, native record ID and what the evidence does or does not prove. | Separate event time from ingestion time. A log and its SIEM copy are not independent sources. |
| **4. State scope and impact** | List the UTC window, devices/accounts/services searched, sources or query versions, and coverage gaps. Say what was verified about access, execution, service impact or disclosure. | Keep unassessed and inconclusive results separate from verified negatives. An indicator match does not prove compromise or attribution. |
| **5. Document decisions and actions** | Record who approved each action, what actually changed, when, and how you verified it. Note service impact and the rollback trigger. | Mark each action as proposed, approved, performed, or verified. Service restored does not automatically mean safe to remove restrictions. |
| **6. Assign follow-up and close only what is complete** | Give each open item an owner, UTC deadline, acceptance check and escalation trigger. State what the next analyst should do first and what sign-off is required. | Do not close an internal hunt because the public review is complete. For an incident, verify recovery with the service owner and follow approved closure procedures. |

### Choose the disposition

| If the evidence shows… | Write… |
| --- | --- |
| No approved local records were searched | **Not assessed** |
| Local records were searched, but essential dates, devices or sources were missing | **Inconclusive** for the missing scope |
| The relevant coverage was verified and no records matched | **No matches in the records reviewed** |
| A match needs more evidence | **Lead requiring validation** |
| Evidence corroborates unauthorized activity | **Escalated to incident response**; record who owns the incident and next update |

Keep raw logs, screenshots with sensitive details, and evidence exports in the approved evidence store. Reference native IDs and custody records in the case, not in a public copy. Follow the [incident response playbook](../hunts/APT29/reference/incident-response-and-mitigation.md) and the [5 Ws and turnover checklist](../hunts/APT29/reference/hunt-validation-checklist.md#the-5-ws-of-threat-hunt-turnover).

## Blank template

Copy from **Record details** through **Corrective actions and handoff**. Replace bracketed fields. Use **unknown**, **not assessed**, or **not applicable** rather than leaving a material gap ambiguous.

### Record details

| Field | Entry |
| --- | --- |
| Title / case ID | [Short title / authorized case ID] |
| Record type / disposition | [Public-source review, internal hunt, or incident] / [Current disposition] |
| Report time / next update | [UTC timestamp] / [UTC timestamp and owner] |
| Technical lead / incident lead | [Role or approved contact] / [If assigned] |
| Severity | [Assigned level and rationale, or not assigned] |

## Executive summary

- **Trigger:** [What prompted the review.]
- **Verified:** [What the best evidence supports.]
- **Unknown:** [What the evidence does not establish.]
- **Decision requested:** [One approval, escalation, or next step.]

## Evidence and timeline

| Event time (UTC) | Source / native record ID | What was observed | Limit or alternative explanation |
| --- | --- | --- | --- |
| [Time or date as documented] | [Source and restricted reference] | [Direct observation] | [Missing context, confidence, or competing explanation] |

## Scope and impact

| Item | Entry |
| --- | --- |
| Approved scope | [UTC window, tenants/sensors, device/account groups, services] |
| Sources and method | [Native logs, query filenames/revisions, indicator pack, coverage checks] |
| Coverage gaps | [Missing dates, sources, devices, fields, or retention] |
| Confirmed impact | [Verified affected assets, access, execution, disclosure or disruption, or not assessed] |
| Attribution | [Evidence and confidence, if assessed; keep vendor attribution separate] |

## Response and recovery

| UTC time | Decision or action | Owner / approver | Status and verification | Rollback or next check |
| --- | --- | --- | --- | --- |
| [Time] | [Action and reason] | [Responsible parties] | [Proposed, approved, performed, or verified; reference] | [Trigger or follow-up] |

If no changes were made, state that explicitly. For incident recovery, record which normal service tasks passed, what monitoring is in place, and who approved staged restoration or closure.

## Corrective actions and handoff

| Owner | Due (UTC) | Next action | Done when / escalate if |
| --- | --- | --- | --- |
| [Named owner] | [Date and time] | [One verifiable task] | [Acceptance evidence / escalation trigger] |

- **Next analyst:** [Who hands off to whom, what to check first, when and where to report, and why it matters.]
- **Closure decision:** [What can close, what stays open, who approves, and any residual risk.]

---

## Complete example: APT29-informed incident report

> **Public-source review, completed December 6, 2026 (UTC).** This example uses an incident-report format to document real threat intelligence. It does not document a confirmed local incident.

| Report field | Completed entry |
| --- | --- |
| Record type | Public-source threat hunt review |
| Local case ID and severity | Not applicable to this review. No internal incident was opened or assigned a severity. |
| Disposition | Public review complete. Internal validation pending. Local exposure, compromise, and impact remain unassessed. |
| Evidence scope | Public reporting from Microsoft, Sekoia, and CYFIRMA. No internal logs or devices were reviewed for this report. |

### Executive summary

[Sekoia’s Poisoned Source investigation](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) gives defenders a concrete lead: check whether monitored mobile devices visited campaign-related destinations during the relevant period. Sekoia assessed the APT29 link with moderate-to-high confidence. CYFIRMA’s separate Crop Up sighting provides context but insufficient detail for a campaign-specific detection. Microsoft’s CaptiveCrunch reporting informs a separate identity and endpoint hunt.

**Decision requested:** Assign a hunt owner and authorize a scoped, read-only check of retained mobile and network logs before drawing a local conclusion.

### Evidence and timeline

| Date (UTC) | Public evidence | What it supports |
| --- | --- | --- |
| September 29, 2026 | [Microsoft’s October 5 CaptiveCrunch update](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/) describes Storm-2945 resuming the campaign on September 29. | A separate identity and endpoint hunt. Do not apply CaptiveCrunch indicators to the mobile campaign or to Crop Up as though they were the same activity. |
| November 4, 2026 | [Sekoia published Poisoned Source](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) after observing activity in mid-October. | A testable mobile exposure hypothesis. A matching visit alone would not prove compromise or data loss. |
| November 28, 2026 | [CYFIRMA’s December 2 profile](https://www.cyfirma.com/research/adversary-unmasked-apt29/) lists a Crop Up sighting dated November 28 without further technical detail. | Context only. The public material reviewed does not establish a link to Poisoned Source. |
| December 6, 2026 | The [public-source hunt report](../hunts/APT29/public-threat-hunt-2026-12-06.md) records the source findings and the proposed validation plan. | Completion of the public review, not completion of an internal hunt. |

### Scope and impact

The review did not search internal telemetry. It therefore cannot establish local matches, affected devices or accounts, unauthorized access, data disclosure, or impact. Report the outcome as **not assessed**, rather than “no matches” or “no compromise.”

### Response and recovery

The repository maintainer reported adding **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to **Microsoft Sentinel threat intelligence** through **Microsoft Defender → Threat intelligence → Intel explorer**. The saved workspace records were not independently verified for this report. Entry alone does not show a local match, a detection rule, or an active block.

No containment, eradication, recovery, or incident notification was performed as part of this public review. Use the [incident response and mitigation playbook](../hunts/APT29/reference/incident-response-and-mitigation.md) if local evidence warrants escalation.

### Corrective actions and handoff

| Proposed owner | Next action | Completion evidence |
| --- | --- | --- |
| Mobile/Endpoint Security and Network Security | Verify device and log coverage for the mid-October activity window, including off-network devices. | Record exact UTC dates, retained sources, monitored groups, and gaps. |
| SOC and Identity | Search approved records where coverage exists. Cross-check credible device-linked leads against authorized sign-in or endpoint records. | Document supporting evidence, alternate explanations, and unresolved leads in the approved case system. |
| Incident response lead | Escalate corroborated unauthorized activity and assign local severity only after review. | Record the decision and rationale. Keep raw evidence out of GitHub. |

## Current TheHive-style IR summary (December 2026)

**Title:** APT29 public-source hunt review: Poisoned Source mobile exposure lead

**Disposition:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

**Summary:** On **December 6, 2026 (UTC)**, the **Cyber Threat Hunter** completed a public-source review of APT29 activity and identified Sekoia’s Poisoned Source mobile campaign as a lead for an internal hunt. The Cyber Threat Hunter reported adding all **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to Microsoft Sentinel threat intelligence through Defender’s Intel explorer. The review did not include internal logs, so local exposure and impact remain unassessed.

**Next action:** Verify retained mobile and network coverage, then validate credible leads against authorized identity and endpoint records.

**Closure decision:** Close the public research task only. Do not close an internal hunt or assert a negative finding without searching authorized records and documenting coverage.

[Full public-source hunt report](../hunts/APT29/public-threat-hunt-2026-12-06.md) · [Leadership briefing with speaker notes](../hunts/APT29/deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx)
