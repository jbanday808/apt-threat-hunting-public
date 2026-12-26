# APT29 proactive threat hunt: public-source report

**Review date:** December 6, 2026 (UTC)

**Record type:** Proactive threat hunt, public-source review.

**Disposition:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

**Trigger:** Recent APT29 reporting, not an internal alert or confirmed security incident.

[Download the leadership briefing (PowerPoint)](deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx).

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## Executive summary

The most recent APT29 sighting I found in public reporting was dated **November 28, 2026**. [CYFIRMA published it on December 2](https://www.cyfirma.com/research/adversary-unmasked-apt29/) under its **Crop Up** label and did not publish additional technical detail for that sighting. This establishes the date and source of the reported activity. It does not provide enough detail to build a reliable Crop Up-specific detection or to identify an affected organization.

For a hunt that defenders can validate, this report uses the latest **detailed campaign report** found in this review: [Sekoia’s November 4 investigation](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) into compromised or lookalike sites targeting mobile visitors. Sekoia discovered the activity in mid-October and linked it to APT29 with **moderate-to-high confidence**. These are two distinct sources and observations. The public material reviewed does not establish that Crop Up was part of Sekoia’s operation.

**Decision requested:** Assign a mobile security or endpoint owner to validate exposure in approved records, with Identity and Incident Response available if the evidence corroborates an affected device or account. No local incident declaration or containment is recommended solely from this intelligence.

## Evidence and timeline

| Date (UTC where applicable) | Public evidence reviewed | How it informs the hunt |
| --- | --- | --- |
| September 29, 2026 | Microsoft observed renewed CaptiveCrunch activity from Storm-2945; it disclosed that observation in its [October 5 update](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/). | Existing cloud/device-code queries and indicators in this repo apply to that separate hunt. Do not treat those indicators as mobile-campaign or Crop Up evidence. |
| Mid-October 2026 | Sekoia identified a mobile-focused campaign involving compromised or impersonated websites and reported a third-party web analytics exposure. | Review mobile web and device security records, then check for identity activity connected to a specific device or user. |
| November 4, 2026 | Sekoia published its detailed investigation and its attribution confidence. It reported targeting of iOS and Android browsers/devices and payloads aimed at collecting browser or device data, including cookies. | Patch status helps prioritize review. A page visit can indicate exposure; it does not establish exploit success, data theft, or reuse of a session. |
| November 28 / December 2, 2026 | CYFIRMA recorded its most recent Crop Up sighting on November 28 and published the profile on December 2. | Record the sighting as intelligence only. No public indicators or case-level evidence for that sighting were available in the profile. |
| December 6, 2026 | Compared the original reporting for dates, campaign names, attribution confidence and what could be verified in local logs. | No endpoint, identity, or network telemetry was searched for this review. No local sightings, affected users, or containment actions were established. |

## Published indicators for the mobile campaign

Use the [Sekoia mobile-campaign IOC pack](iocs/poisoned-source.md) for this report’s mobile hypothesis. Its [defanged CSV](iocs/poisoned-source-iocs.csv) contains 18 indicators from the public tables. [Defender query 10](../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) searches visible endpoint records only; verify mobile visibility and retention first. These are not indicators for Crop Up or CaptiveCrunch.

### Indicator intake status

The repository maintainer reported adding all **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to Microsoft Sentinel threat intelligence through **Microsoft Defender → Threat intelligence → Intel explorer**. The published review did not independently verify the saved workspace records. This was an intelligence intake action. It does not establish a local sighting, prove compromise, or show that a detection rule or block was enabled. See the [Defender indicator walkthrough](iocs/defender-indicator-guide.md#4-find-the-right-place-from-threat-intelligence-overview) for how the indicators were entered.

**December 12, 2026 HST follow-up:** The exact AndroSnitch SHA-256 returned a non-deleted [Sentinel intelligence row](assets/defender/32_sentinel-androsnitch-indicator-query.png). This verification covers one hash, not all 18 reported entries. Historical Android telemetry was unavailable in the scoped Splunk review; local exposure and impact remain **not assessed**. See the [case disposition](../../templates/incident-report.md#december-12-follow-up-androsnitch-splunk-coverage).

## Internal hunt to run with authorized telemetry

Use the [campaign-specific telemetry and log-source guide](reference/telemetry-and-log-sources.md) to select and verify sources before searching. It distinguishes mobile DNS and web visibility from identity and endpoint corroboration.

**Hypothesis:** A managed phone or tablet encountered campaign-related web infrastructure and then produced independent signs of compromise or unusual account activity. Consider authorized BYOD data only if company policy and the investigation scope allow it.

1. **Set scope and verify coverage.** Start with the mid-October period in Sekoia’s report and expand backward only to relevant source-documented dates and within retention. Record the exact UTC window and device cohorts. Compare a known test record from each available mobile security, device management, proxy/DNS, or cloud identity source against its collected copy. Note off-network and unmonitored devices.
2. **Look for web exposure in retained logs.** Use campaign-tagged indicators from the original report or an approved threat-intelligence feed, without visiting the destinations. Record the indicator’s source and dates. Separate a DNS lookup, a blocked navigation, and an observed allowed connection. Confirm the device mapping rather than relying on a shared network address.
3. **Check the device.** Corroborate meaningful web exposure with the device’s operating system and browser version at the time, mobile security alerts, and available endpoint evidence. An unpatched device increases concern; it does not prove a compromise. Preserve evidence with the mobile or DFIR owner if independent signals warrant investigation.
4. **Check the account.** Review relevant Entra or equivalent sign-in records and supported web application audit events for the mapped identity. Examine unusual sessions or access to sensitive resources. Time or IP overlap alone is weak evidence. A cookie-targeting campaign does not mean any local cookie was stolen or reused.
5. **Classify the result and hand off.** A lone network match is an exposure lead. Corroborated evidence of unauthorized activity warrants incident escalation. If evidence is missing, record the gap and the owner; if a properly scoped search produces no matches, report only “no matches in the records reviewed.”

ATT&CK reference: [T1189 Drive-by Compromise](https://attack.mitre.org/techniques/T1189/) for the published website-delivery behavior. [T1550.004 Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/) is an investigation hypothesis **only** unless supported by observed session reuse. Do not mark local ATT&CK behaviors as observed from a vendor report alone.

## Response and mitigation

- **Exposure lead only:** Check whether access was blocked, verify patch status and device identity, and record evidentiary gaps. Revalidate any proposed block with the network owner because infrastructure may be shared or reassigned.
- **Corroborated unauthorized device or account activity:** Escalate under the approved incident process, preserve records, and coordinate targeted device restrictions and session revocation with Endpoint and Identity. Confirm that the suspect access stopped and that legitimate users can recover securely. Do not declare data disclosure without evidence.
- **Reduce recurrence:** Update supported mobile operating systems and browsers, verify device compliance coverage, and review sensitive app/session access policies. Re-test logging and detection with approved benign or synthetic records. Follow the [full incident response lifecycle](../../incident-response/APT29/incident-response-and-mitigation.md#full-incident-response-lifecycle) for preparation through post-incident review. These are proposed response steps, not actions performed in this public-source review.

**Recommended controls:** See the [Microsoft-based mitigation checklist](../../incident-response/APT29/incident-response-and-mitigation.md#microsoft-based-mitigation) for phased Entra device-code restrictions, phishing-resistant authentication, safer travel connectivity, OAuth and mailbox access review, and managed mobile compliance. These are proposed mitigations; this review did not change policies or apply containment.

## TheHive-style IR summary

**Title:** APT29 public-source hunt review: November 2026 reporting

**Review completed:** December 6, 2026 (UTC)

**Record type:** Threat-intelligence hunt review. No internal incident was opened for this review.

**Disposition:** Public-source review complete. Internal validation not performed. Local exposure, compromise, and impact remain unassessed.

**Summary:** On **December 6, 2026 (UTC)**, the **Cyber Threat Hunter** completed a public-source review of APT29 activity and identified Sekoia’s Poisoned Source mobile campaign as a lead for an internal hunt. The Cyber Threat Hunter reported adding all **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to Microsoft Sentinel threat intelligence through Defender’s Intel explorer. The review did not include internal logs, so local exposure and impact remain unassessed.

| IR field | Completed entry |
| --- | --- |
| Trigger and scope | Reviewed public APT29 campaign reports and distinguished observation dates from publication dates. The review did not access internal log sources or devices. |
| Most recent public sighting found | [CYFIRMA’s December 2 report](https://www.cyfirma.com/research/adversary-unmasked-apt29/) records a November 28 sighting under its Crop Up label. It does not publish enough technical detail for a Crop Up-specific detection. |
| Separate campaign with usable hunt detail | [Sekoia’s November 4 investigation](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) describes compromised or lookalike websites that targeted iOS and Android visitors. Sekoia assesses the APT29 link with moderate-to-high confidence. The sources reviewed do not connect this operation to Crop Up. |
| Local findings and severity | Not assessed. No local matches, affected systems, data disclosure, or organizational severity can be established from this review. |
| Response actions taken | Public reporting reviewed and documented. The repository maintainer reported adding all **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to Microsoft Sentinel threat intelligence through **Microsoft Defender → Threat intelligence → Intel explorer**. No containment, eradication, recovery, or notifications were performed as part of this review. |
| Handoff and escalation | Proposed owner: Mobile/Endpoint Security. Verify available mobile and network records, then ask Identity to validate any credible device-linked lead. Escalate if independent evidence corroborates unauthorized activity. |

**Shift turnover:** Start with the [5 Ws](reference/hunt-validation-checklist.md#the-5-ws-of-threat-hunt-turnover), then use the [handoff template](reference/hunt-validation-checklist.md#copy-ready-turnover-note) to pass the authorized scope, coverage gaps, and next validation step to the incoming analyst.

**Closure decision:** Close the public research task after recording the source findings and the proposed validation steps. Do not close an internal hunt or report “no matches” without searching approved telemetry and documenting its coverage.

## References

See the [consolidated APT29 references](reference/references.md) for the original campaign reporting, IOC tables, platform documentation, ATT&CK mappings, and response guidance used in this hunt.
