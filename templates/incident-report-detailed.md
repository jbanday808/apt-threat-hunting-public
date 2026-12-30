[Back to concise template](incident-report.md)

# Incident report: [title]

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, if a suspicious file is found on a computer, an analyst records what happened, what evidence supports the findings and what actions are recommended. A threat hunt report documents the search for suspicious activity; an incident report documents an event requiring a confirmed or authorized response.

Copy the [blank template](#blank-template) into your approved case system. Use it to write either a hunt report or an incident report. A public-source lead or unverified match is **not** a confirmed incident; leave incident severity **not assigned** unless the incident lead assigns it.

[Jump to the completed APT29 public-source example](#complete-example-apt29-informed-incident-report) · [December 12 handset lab follow-up](#december-12-follow-up-handset-dns-lab-validation) · [AndroSnitch Splunk follow-up](#december-12-follow-up-androsnitch-splunk-coverage) · [TheHive-style summary](#current-thehive-style-ir-summary-december-2026)

## How to fill out the report

| Step | What to enter | Check before moving on |
| --- | --- | --- |
| **1. Identify the case** | Record the type of investigation, assigned owner, report time (UTC), current status and next update. For a confirmed incident, include the authorized case ID, incident lead and assigned severity. | Do not assign an incident ID or severity to a public-source review. |
| **2. Summarize the investigation** | Explain why the investigation started, the strongest verified finding, what remains unknown and the next decision needed. | Separate published threat reporting from your own findings. |
| **3. Build the timeline** | Record when each event happened, where the evidence came from, its original record ID and what it showed. | Use UTC; distinguish when an event happened from when its log arrived. A copied log is not a second independent event. |
| **4. Explain scope and impact** | List the dates, computers, accounts, services and logs reviewed. Identify missing records and any confirmed effect on systems or information. | A suspicious match is a lead, not automatic proof of compromise or attacker identity. |
| **5. Record response actions** | List what action was suggested, approved or completed, who authorized it, and how it was verified. Note any business disruption and when an action should be reversed. | Do not describe a recommendation as completed. Restored service alone does not prove that all risk is removed. |
| **6. Assign follow-up and handoff** | Record the next action, responsible person, deadline (UTC), how to verify completion and when to escalate. | Close only verified completed work. For incidents, confirm recovery with the service owner and follow approved closure procedures. |

### Choose the disposition

**What is disposition?** Disposition is the current result or status of an investigation. For example, if a search found no matching records but important logs were missing, the correct disposition is inconclusive rather than no compromise.

| If the evidence shows… | Write… |
| --- | --- |
| No approved local records were searched | **Not assessed** |
| Local records were searched, but essential dates, devices or sources were missing | **Inconclusive** for the missing scope |
| The relevant coverage was verified and no records matched | **No matches in the records reviewed** |
| A match needs more evidence | **Lead requiring validation** |
| Evidence corroborates unauthorized activity | **Escalated to incident response**; record who owns the incident and next update |

Keep raw logs, screenshots with sensitive details, and evidence exports in the approved evidence store. Reference native IDs and custody records in the case, not in a public copy. Follow the [incident response playbook](../incident-response/APT29/incident-response-and-mitigation.md) and the [5 Ws and turnover checklist](../threat-hunt/APT29/reference/hunt-validation-checklist.md#the-5-ws-of-threat-hunt-turnover).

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

**What is an executive summary?** An executive summary is a short explanation of the investigation's most important facts. For example, a summary may state that a suspicious file was identified, a launch was unsuccessful, and no compromise was confirmed. It helps a manager understand the result without reading every technical detail.

- **Trigger:** [What prompted the review.]
- **Verified:** [What the best evidence supports.]
- **Unknown:** [What the evidence does not establish.]
- **Decision requested:** [One approval, escalation, or next step.]

## The 5 Ws

**What are the 5 Ws?** The 5 Ws are five basic questions that help explain an event. For example, they tell a reader who investigated an alert, what was found, when and where it occurred, and why the review was necessary.

- **Who:** [Analyst / affected people or accounts, if confirmed.]
- **What:** [Observed activity or verified findings.]
- **When:** [Investigation window and event times in UTC.]
- **Where:** [Approved environment, devices or services reviewed.]
- **Why:** [Purpose of the hunt or investigation.]

## Evidence and timeline

**What is an evidence timeline?** An evidence timeline lists verified events in the order they occurred. For example, it may show when a suspicious file appeared and when a security alert was recorded. A timeline helps analysts compare events without assuming that one caused another.

| Event time (UTC) | Source / native record ID | What was observed | Limit or alternative explanation |
| --- | --- | --- | --- |
| [Time or date as documented] | [Source and restricted reference] | [Direct observation] | [Missing context, confidence, or competing explanation] |

## Scope and impact

**What is scope and impact?** Scope describes what the analyst actually examined; impact describes the confirmed effect of the event. For example, reviewing records from one computer does not establish what happened on every computer. State the verified limits and any confirmed disruption or unauthorized activity.

| Item | Entry |
| --- | --- |
| Approved scope | [UTC window, tenants/sensors, device/account groups, services] |
| Sources and method | [Native logs, query filenames/revisions, indicator pack, coverage checks] |
| Coverage gaps | [Missing dates, sources, devices, fields, or retention] |
| Confirmed impact | [Verified affected assets, access, execution, disclosure or disruption, or not assessed] |
| Attribution | [Evidence and confidence, if assessed; keep vendor attribution separate] |

## Root Cause Analysis (RCA)

**What is root cause analysis?** RCA is the process of determining why an event occurred. For example, when a suspicious file appears on a computer, an analyst examines the available records to identify how it arrived and why it was allowed. If the evidence is incomplete, document the cause as unknown rather than guessing.

| Area | Finding |
| --- | --- |
| Initial exposure | [How the event began, if verified.] |
| Root cause / possible explanation | [Confirmed cause or clearly labeled possible explanation.] |
| Contributing factors and limitations | [Relevant control weaknesses or missing evidence.] |
| Confirmed impact | [Verified consequences, or not assessed.] |
| Recommended corrective action | [Action supported by the findings.] |

## Response and recovery

**What is incident response?** Incident response is the process of investigating and addressing a confirmed security incident. For example, an approved response may include isolating an affected computer and restoring verified clean files. Recommendations are not completed actions until they are performed and verified.

| UTC time | Decision or action | Owner / approver | Status and verification | Rollback or next check |
| --- | --- | --- | --- | --- |
| [Time] | [Action and reason] | [Responsible parties] | [Proposed, approved, performed, or verified; reference] | [Trigger or follow-up] |

If no changes were made, state that explicitly. For incident recovery, record which normal service tasks passed, what monitoring is in place, and who approved staged restoration or closure.

## Corrective actions and handoff

**What is an incident handoff?** An incident handoff is a clear summary passed to the next responsible analyst or team. For example, it identifies what has been verified, which records are missing, and what must be checked next. This helps the investigation continue without repeating work.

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
| December 6, 2026 | The [public-source hunt report](../threat-hunt/APT29/public-threat-hunt-2026-12-06.md) records the source findings and the proposed validation plan. | Completion of the public review, not completion of an internal hunt. |

### Scope and impact

The review did not search internal telemetry. It therefore cannot establish local matches, affected devices or accounts, unauthorized access, data disclosure, or impact. Report the outcome as **not assessed**, rather than “no matches” or “no compromise.”

### Response and recovery

The repository maintainer reported adding **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to **Microsoft Sentinel threat intelligence** through **Microsoft Defender → Threat intelligence → Intel explorer**. The saved workspace records were not independently verified for this report. Entry alone does not show a local match, a detection rule, or an active block.

No containment, eradication, recovery, or incident notification was performed as part of this public review. Use the [incident response and mitigation playbook](../incident-response/APT29/incident-response-and-mitigation.md) if local evidence warrants escalation.

### Corrective actions and handoff

| Proposed owner | Next action | Completion evidence |
| --- | --- | --- |
| Mobile/Endpoint Security and Network Security | Verify device and log coverage for the mid-October activity window, including off-network devices. | Record exact UTC dates, retained sources, monitored groups, and gaps. |
| SOC and Identity | Search approved records where coverage exists. Cross-check credible device-linked leads against authorized sign-in or endpoint records. | Document supporting evidence, alternate explanations, and unresolved leads in the approved case system. |
| Incident response lead | Escalate corroborated unauthorized activity and assign local severity only after review. | Record the decision and rationale. Keep raw evidence out of GitHub. |

## December 12 follow-up: handset DNS lab validation

**Record type:** Controlled practice and coverage check. **Disposition:** Lab verification passed; local Poisoned Source exposure and impact remain **not assessed**. **Severity:** Not assigned.

### Executive summary

The lab captured one benign DNS lookup on a test handset, manually imported that record into Splunk, and verified that the exact-hostname search distinguished a match from a lookalike. The original phone record and the Splunk copy show the same event; they are not independent evidence. No campaign indicator search or incident response action was performed in this exercise.

### Evidence and timeline

All times are UTC on December 12, 2026. The first row uses the phone's reported first-seen time. The other rows describe later checks, not additional phone events.

| Event or validation time (UTC) | Evidence | Verified result | What it does not prove |
| --- | --- | --- | --- |
| 21:21:09.099 | Controlled PCAPdroid capture | Samsung Internet made a DNS/UDP query for the documentation hostname **example.com**. | A DNS lookup does not establish that the page loaded or that any campaign destination was contacted. |
| After the capture | [Splunk manual import verification](../threat-hunt/APT29/assets/defender/23_galaxy-dns-manual-import.png) | One CSV record was searchable in the lab index. The query name and event time matched the captured record. | This was a manual file upload, not continuous collection. The event time is not the upload time. |
| After the import | [Three-row exact-match test](../threat-hunt/APT29/assets/defender/24_galaxy-dns-exact-match-test.png) | Only the fictional exact hostname matched after lowercasing and removing its trailing dot. The fictional lookalike and benign handset query did not match. | This validates the search logic on practice cases. No real campaign indicators or exposed devices were assessed. |

### Scope and handoff

- **Verified scope:** One test handset, one benign query, one manual Splunk import, and two fictional comparison rows. Before the manual upload, a search of the existing Splunk feeds did not yield a record that could be tied to the phone.
- **Coverage gap:** No retained, device-attributable mobile DNS or web feed was verified for **October 10 through November 4, 2026 UTC**. The December test cannot fill that historical gap, and it does not verify the phone's ordinary browsing path, cellular traffic, or other devices.
- **Next analyst:** With the approved network or mobile logging owner, confirm which devices, apps, and network paths were covered, which campaign dates were retained, and whether a known event can be tied to a device. Search only the verified scope. Without that evidence, leave the real hunt **not assessed**; do not report “no matches.”
- **Closure decision:** The practice checks passed. The subsequent [AndroSnitch follow-up](#december-12-follow-up-androsnitch-splunk-coverage) closed the historical Splunk review as **not assessed**. No incident, containment, or impact determination resulted.

[Reproduce the Galaxy DNS lab in Splunk](../threat-hunt/APT29/beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it)

## December 12 follow-up: AndroSnitch Splunk coverage

**Record type:** Poisoned Source coverage review and synthetic search validation, completed December 12, 2026 HST. **Disposition:** Historical Android exposure **not assessed**. **Severity:** Not assigned.

| Check | Result | Limit |
| --- | --- | --- |
| October 10 through November 4, 2026 UTC | The Splunk coverage query returned no searchable events in the scoped window. | This was an inventory check, not an indicator search. |
| All-time source inventory | Oldest visible data was from December 6. Sources were Windows event logs, Sysmon, Linux syslog, and one manual phone CSV. No separate historical router, DNS resolver, or mobile security records were available. | A December phone test cannot establish coverage for October or November. |
| [Synthetic SHA-256 check](../threat-hunt/APT29/assets/defender/26_androsnitch-synthetic-sha256-test.png) | A seeded row returned **EXACT MATCH**; a row without a hash returned **NO HASH RECORDED**. | Both rows were synthetic. No file presence, execution, or detection was established. |
| [Windows PowerShell DNS control](../threat-hunt/APT29/assets/defender/28_splunk-sysmon-dns-control.png) | One benign `example.com` lookup was recorded as Sysmon Event ID 22. | Verifies Windows DNS ingestion only. |
| [Sentinel indicator intake](../threat-hunt/APT29/assets/defender/32_sentinel-androsnitch-indicator-query.png) | The public AndroSnitch SHA-256 was queryable and not deleted. | No Android telemetry, detection, or block was verified. |

**Closure and handoff:** Close this historical Splunk review as a coverage gap, not as “no matches.” No local exposure or impact determination, incident declaration, or response action resulted. Resume historical review only if authorized records covering the relevant devices and dates become available. For future hunts, retain mobile telemetry and validate it with a known benign event. [Reproduce the Splunk check](../threat-hunt/APT29/beginner-spl-walkthrough.md#8-androsnitch-coverage-and-sha-256-practice).

## December 12 follow-up: Sentinel identity coverage

**Record type:** Lab setup and telemetry validation. **Disposition:** Ingestion verification pending; local CaptiveCrunch exposure and impact **not assessed**. **Severity:** Not assigned.

| Evidence | What it shows | Limit |
| --- | --- | --- |
| Native Entra sign-in logs | Successful interactive sign-ins were visible at the source. | This does not establish delivery to Sentinel. |
| Initial workspace queries | No interactive sign-in events returned in the checked windows. | This is a visibility gap, not a campaign finding. |
| Diagnostic export and entitlement | Four categories were selected for the workspace; the diagnostic save was reported and Entra ID P2 was activated. | Post-setup export has not been verified. |

**Next analyst:** Confirm the saved route, generate one approved benign interactive sign-in, and match its correlation ID and UTC event time in `SigninLogs`. Record coverage and retention by source before any campaign-window search. [Reproduce the lab](../threat-hunt/APT29/beginner-sentinel-identity-lab.md).

## Current TheHive-style IR summary (December 2026)

**Title:** APT29 public-source hunt review: Poisoned Source mobile exposure lead

**Disposition:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

**Summary:** On **December 6, 2026 (UTC)**, the **Cyber Threat Hunter** completed a public-source review of APT29 activity and identified Sekoia’s Poisoned Source mobile campaign as a lead for an internal hunt. The Cyber Threat Hunter reported adding all **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to Microsoft Sentinel threat intelligence through Defender’s Intel explorer. The review did not include internal logs, so local exposure and impact remain unassessed.

**Lab update:** The [December 12 practice checks](#december-12-follow-up-handset-dns-lab-validation) verified one manual handset import and the exact-match search logic. They did not change the disposition of the real hunt.

**Next action:** Verify retained mobile and network coverage, then validate credible leads against authorized identity and endpoint records.

**Closure decision:** Close the public research task only. Do not close an internal hunt or assert a negative finding without searching authorized records and documenting coverage.

[Full public-source hunt report](../threat-hunt/APT29/public-threat-hunt-2026-12-06.md) · [Leadership briefing with speaker notes](../threat-hunt/APT29/deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx)
