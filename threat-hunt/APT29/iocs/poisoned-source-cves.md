# Poisoned Source: malware and CVEs to investigate

Use this guide to answer three separate questions: **Was the phone vulnerable at the time? Is it patched now? Is there independent evidence of unauthorized activity?** A “yes” to the first question does not answer the third. No malware download, exploit test, or visit to a listed destination is needed.

**Scope:** This is a defensive follow-up to [Sekoia’s November 4, 2026 Poisoned Source report](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits). Sekoia assessed the APT29 link with moderate-to-high confidence. The [public-source hunt](../public-threat-hunt-2026-12-06.md) did not search internal logs. Local exposure, exploitation, and impact have not been assessed.

**What is a CVE?** CVE (Common Vulnerabilities and Exposures) is an identifier for a publicly documented security weakness. For example, an analyst can check whether a device has an update addressing a reported CVE. A vulnerable device is not automatically a compromised device.

## 1. Pick the device and time window

1. Open the approved case. Record the mobile owner, device group, and exact UTC dates. If a network lead exists, preserve its source, event ID, hostname, action, and time.
2. Map the event to a device using authorized inventory and connection records. A shared IP is not a device identifier. If you cannot map it reliably, record **device unknown** rather than guessing.
3. Collect **dated** device-management inventory for the activity window, plus a fresh check-in for current posture. If only today’s inventory is available, assess today's posture and leave the historical result **unknown**.

**Checkpoint:** You know which device and date each record describes, or you have documented the gap. Keep identifying details in the case system, not the public repo.

## CVEs reported in this campaign

Sekoia reported **eight distinct CVEs** in delivered variants. Use this list to select advisories for patch verification, not to infer which vulnerability affected a device. The publisher also mentions other entries that were not used in this delivery; those are not part of this eight-item checklist. Do not reuse this list for CaptiveCrunch or Crop Up.

| Platform to check | CVEs to look up | Evidence to collect |
| --- | --- | --- |
| **iPhone / iPad** | [CVE-2025-43529](https://www.cve.org/CVERecord?id=CVE-2025-43529), [CVE-2024-27834](https://www.cve.org/CVERecord?id=CVE-2024-27834), [CVE-2026-20700](https://www.cve.org/CVERecord?id=CVE-2026-20700), [CVE-2025-14174](https://www.cve.org/CVERecord?id=CVE-2025-14174), [CVE-2025-43510](https://www.cve.org/CVERecord?id=CVE-2025-43510), [CVE-2025-43520](https://www.cve.org/CVERecord?id=CVE-2025-43520) | Exact model, OS version and build, and the matching [Apple security release](https://support.apple.com/en-us/100100). A browser user-agent string or desktop Chrome advisory cannot verify an iOS fix. |
| **Android** | [CVE-2026-3910](https://www.cve.org/CVERecord?id=CVE-2026-3910), [CVE-2025-27038](https://www.cve.org/CVERecord?id=CVE-2025-27038) | Exact model, installed Chrome version, OS build and manufacturer security patch level. Check [Chrome releases](https://chromereleases.googleblog.com/) for the Android browser and the manufacturer’s bulletin for the device build. [Android Security Bulletins](https://source.android.com/docs/security/bulletin) provide platform context. |

## 2. Verify each applicable fix

1. Open the CVE record and follow the **vendor advisory** for the device’s actual platform and supported release line. Record which models, software builds or components are affected. Do not use a fix listed for another platform or a different device model.
2. Compare the advisory with the **historical build** and the **current build** separately. On Android, check Chrome and the manufacturer’s OS/firmware patch independently. Updating the browser does not prove the device-level fix was installed.
3. Record two findings, one for each date: **affected** (the known build is in the affected scope), **fixed** (the vendor’s fix is verified on the installed build), **not applicable** (vendor scope excludes the device/component), or **unknown** (not enough evidence).
4. If a fix is missing, record the device owner, supported update path and due date. Recheck the installed build after an approved rollout. An update assignment or compliance flag is not proof the device installed the fix.

**Checkpoint:** Each determination names the device/model, build, evidence date, and vendor advisory that supports it. If the release line or patch status cannot be verified, leave it **unknown**.

## 3. Optionally check current Defender inventory

1. In **Microsoft Defender → Investigation & response → Hunting → Advanced hunting**, confirm the tenant and that the authorized device is actually reporting. Copy the **Defender for Endpoint device ID**, not the Entra device ID.
2. Open [query 15](../../../detection-engineering/APT29/queries/15-poisoned-source-cve-inventory-mde.kql). Replace the `MdeDevice` placeholder with that ID and run the read-only search.
3. For a row, record the CVE, software/version and recommended update. Verify it against device management and the applicable vendor advisory. The [Defender table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table) is vulnerability inventory, not an exploitation log.
4. If the table is unavailable or returns nothing, verify platform support, device scope and reporting. Use authorized mobile-device management records and vendor guidance instead. An empty result does not establish a patch or clear the device.

## 4. Check exposure separately from exploitation

1. Verify that DNS, proxy, per-app VPN or mobile threat-defense records covered the relevant app, device and date. For off-network phones, a corporate resolver may not see cellular traffic. If visibility is missing, mark that route **inconclusive**.
2. Use the [mobile telemetry guide](../reference/telemetry-and-log-sources.md#poisoned-source-mobile-exposure-first) to check the original hostname, whether traffic was blocked or allowed, and whether a connection was recorded. A DNS answer does not prove a visit; a connection does not establish exploitation.
3. Corroborate a credible device-linked lead with authorized mobile, endpoint, identity or workload records. A vulnerable build plus a hostname match is a reason to investigate, not a finding of compromise or data theft. Missing file hashes on mobile do not rule out activity.
4. Escalate corroborated unauthorized activity through the [incident response playbook](../../../incident-response/APT29/incident-response-and-mitigation.md). Do not wait for APT29 attribution. For an unverified lead, preserve evidence and name the next verification step.

## What to record from MalwareBazaar

**Optional, metadata only.** Sekoia calls the Android payload **AndroSnitch**. DarkSword refers to reported iOS tooling, not the Android payload. Treat an observed file hash, any reported family label, and evidence of execution as separate facts.

1. Find the **already public** AndroSnitch SHA-256 in the [published indicator CSV](poisoned-source-iocs.csv). If your process allows, compare that exact public hash in a trusted metadata view. Do not upload files, private hashes, or case evidence.
2. Record the exact hash, file type, reported label, submission time and lookup time in UTC, with the source. Submission time is not a campaign observation date. If the public hash has no exact metadata result, report **“No matching metadata record at lookup time.”** Do not substitute a similarly named file.
3. Use [Defender query 10](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) only for matching authorized retained records. Run its network and file blocks separately. Practice hash correlation with the benign `FStatus01` file record in the [offline Zeek exercise](../zeek/README.md), not a live sample.

## 5. Record the outcome and hand off

| Field | Record in the approved case |
| --- | --- |
| Device and time | Verified device ID and model, historical UTC window, current check-in time |
| Patch evidence | CVE, vendor advisory, dated historical build, current build, and separate historical/current conclusions |
| Exposure evidence | Source coverage, original event IDs, device mapping, observed actions, and any blind spots |
| Disposition | Patch issue only, exposure lead requiring validation, inconclusive for a gap, or escalated with corroborating evidence |
| Next action | Named owner, UTC deadline, how to verify completion, and when to escalate |

**Example wording, not a local finding:** “The current build contains the vendor fix. Historical patch status is unknown because no device inventory was retained for the exposure window. Network and identity records still need validation.”
