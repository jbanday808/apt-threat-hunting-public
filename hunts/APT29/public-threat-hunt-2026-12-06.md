# APT29 public-source hunt report: recent activity and mobile exposure

**Review date:** December 6, 2026 (UTC)  
**Record type:** Nonfictional public-intelligence review and proposed internal hunt  
**Disposition:** Public research reviewed. Internal hunt not run; local exposure, impact, and attribution not assessed.  
**Trigger:** Recent APT29 reporting, not an internal alert or confirmed security incident.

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
| December 6, 2026 | Compared the original reporting for dates, campaign names, attribution confidence and what could be verified in local logs. | No live tenant, endpoint or network logs were searched. No local matches, counts, affected users, or response actions are claimed. |

## Internal hunt to run with authorized telemetry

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
- **Reduce recurrence:** Update supported mobile operating systems and browsers, verify device compliance coverage, and review sensitive app/session access policies. Re-test logging and detection with approved benign or synthetic records. Follow the [response playbook](incident-response-and-mitigation.md) for escalation, verification, and owner sign-off.

## TheHive-style IR summary

**Title:** APT29 public-source findings: November 2026  
**Record type:** Threat intelligence review, not an internal incident  
**Disposition:** Public reporting reviewed. Internal validation not performed.

- **November 28 sighting:** [CYFIRMA’s December 2 profile](https://www.cyfirma.com/research/adversary-unmasked-apt29/) records an APT29 sighting on November 28 under its **Crop Up** label. The profile provides no technical details for that sighting, so it cannot support an indicator search specific to Crop Up.
- **Separate mobile investigation:** [Sekoia’s November 4 report](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) describes a campaign it uncovered in mid-October involving compromised or lookalike websites targeting iOS and Android visitors. Sekoia assessed the APT29 link with **moderate-to-high confidence**. The reviewed sources do not establish that this campaign and Crop Up were connected.
- **Local finding:** None assessed. This review did not use internal logs. It cannot establish whether an organization’s devices or accounts were exposed, whether unauthorized access occurred, or whether data was disclosed.
- **Recommended next step (not performed):** Confirm the mobile, network, and identity logs available for the relevant period. If those records show a credible exposure lead, verify the device and account mapping and review related identity and workload records before escalating.
