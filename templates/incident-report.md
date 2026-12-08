# Incident report: [title]

Copy the blank template into your approved case system. Use a hunt record, not an incident severity, if no local incident has been established. [Jump to the completed APT29 public-source example](#complete-example-apt29-informed-incident-report).

Case ID / severity / status / technical lead / incident commander / report timestamp (UTC) / next update.

## Executive summary
What happened? What operations or data are at risk? What is contained? What decision is needed?

## Evidence and timeline
UTC time | observation | source and record ID | confidence | limitation. Separate facts, inference, missing evidence, and alternative explanations. Keep restricted evidence and chain of custody in the approved case system.

## Scope and impact
Affected tenants, people, systems, services and data categories. State date range, sources reviewed, coverage limits, known impact, disposition and attribution confidence separately.

## Response and recovery
Record decisions, approvals, actions taken, rollback, and verification results. Identify remaining risk, rollback conditions and business owner sign-off.

## Corrective actions and handoff
Owner | due date | work | acceptance test | status. Include open questions and next shift’s actions, legal/privacy review where applicable, and closure criteria.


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

No containment, eradication, recovery, or incident notification was performed as part of this public review. Use the [incident response and mitigation playbook](../hunts/APT29/incident-response-and-mitigation.md) if local evidence warrants escalation.

### Corrective actions and handoff

| Proposed owner | Next action | Completion evidence |
| --- | --- | --- |
| Mobile/Endpoint Security and Network Security | Verify device and log coverage for the mid-October activity window, including off-network devices. | Record exact UTC dates, retained sources, monitored groups, and gaps. |
| SOC and Identity | Search approved records where coverage exists. Cross-check credible device-linked leads against authorized sign-in or endpoint records. | Document supporting evidence, alternate explanations, and unresolved leads in the approved case system. |
| Incident response lead | Escalate corroborated unauthorized activity and assign local severity only after review. | Record the decision and rationale. Keep raw evidence out of GitHub. |

## Current TheHive-style IR summary (December 2026)

**Title:** APT29 public-source hunt review: Poisoned Source mobile exposure lead

**Disposition:** Public review complete. Internal validation pending. No confirmed local incident.

**Summary:** On **December 6, 2026 (UTC)**, the **Cyber Threat Hunter** completed a public-source review of APT29 activity and identified Sekoia’s Poisoned Source mobile campaign as a lead for an internal hunt. The Cyber Threat Hunter reported adding all **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to Microsoft Sentinel threat intelligence through Defender’s Intel explorer. The review did not include internal logs, so local exposure and impact remain unassessed.

**Next action:** Verify retained mobile and network coverage, then validate credible leads against authorized identity and endpoint records.

**Closure decision:** Close the public research task only. Do not close an internal hunt or assert a negative finding without searching authorized records and documenting coverage.

[Full public-source hunt report](../hunts/APT29/public-threat-hunt-2026-12-06.md) · [Leadership briefing with speaker notes](../hunts/APT29/APT29_Leadership_Threat_Hunt_Brief.pptx)
