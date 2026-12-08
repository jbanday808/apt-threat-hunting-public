# Poisoned Source: malware and CVEs to investigate

**Use this page for patch triage or public hash metadata. No sample download is needed.** Sekoia calls the final Android payload **AndroSnitch** and reports collection of Chrome data and saved Wi-Fi credentials. On iOS, the report describes cookie theft and a broader spyware payload; **DarkSword is the iOS exploit kit, not the name of the Android stealer**. The fingerprinting JavaScript in the diagram is a separate artifact: seeing a loader does not establish that the final payload ran.

## What to record from MalwareBazaar

1. In the [Poisoned Source IOC table](poisoned-source-iocs.csv), locate the SHA-256 row labeled `AndroSnitch`. Compare that **already public** hash with metadata in an approved MalwareBazaar view. Do not upload organizational files, private hashes, or incident evidence.
2. Record the exact SHA-256, reported file type, family labels, first submission time (UTC), source, and lookup time. Compare those fields with [Sekoia's published inventory](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits#iocs). A file can be a mobile payload without being a standalone APK. A submission date is not a campaign first-seen date.
3. If there is no exact match, record **“no metadata record found at lookup time.”** This repository does not verify MalwareBazaar availability. A similarly named family, a generic Android stealer, or a Windows password stealer is not a substitute for a campaign sample. Keep any comparison labeled as such.
4. No live sample is needed: use the **benign** `FStatus01` fixture in the [Zeek exercise](../zeek/README.md) to practice hash correlation. Use [Defender query 10](../queries/10-poisoned-source-mobile-ioc-matches-mde.kql) on authorized retained records for real file IOCs. Do not download or run malware or try the reported vulnerabilities on a device.

## CVEs reported in this campaign

The [November 4 Sekoia report](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) identifies **eight distinct CVEs** in the three delivered variants. Its link to APT29 is an assessment (moderate-to-high confidence). The classification below is the publisher's, not a reconstruction of how to exploit the flaws. Follow the linked CVE records for vendor advisories.

| Platform in the report | CVEs reported as used | Defender's check |
| --- | --- | --- |
| Class A: iOS / Safari | [CVE-2025-43529](https://www.cve.org/CVERecord?id=CVE-2025-43529), [CVE-2024-27834](https://www.cve.org/CVERecord?id=CVE-2024-27834) | Compare the historical iOS build with Apple's advisories. A Safari name or user-agent string is not a patch inventory. |
| Class B: iOS / DarkSword | [CVE-2025-43529](https://www.cve.org/CVERecord?id=CVE-2025-43529) (also Class A), [CVE-2026-20700](https://www.cve.org/CVERecord?id=CVE-2026-20700), [CVE-2025-14174](https://www.cve.org/CVERecord?id=CVE-2025-14174), [CVE-2025-43510](https://www.cve.org/CVERecord?id=CVE-2025-43510), [CVE-2025-43520](https://www.cve.org/CVERecord?id=CVE-2025-43520) | Verify fixes for the actual OS release line, including [Apple's WebKit advisory](https://support.apple.com/en-us/125885). A desktop Chrome advisory alone does not establish iOS patch status. |
| Class C: Chrome on Android | [CVE-2026-3910](https://www.cve.org/CVERecord?id=CVE-2026-3910), [CVE-2025-27038](https://www.cve.org/CVERecord?id=CVE-2025-27038) | Check the installed browser **and** the manufacturer's firmware/security patch level for the affected Qualcomm component. A browser update does not establish a driver fix. |

**Deliberately excluded from the eight:** Sekoia describes CVE-2024-27808 and CVE-2024-27833 as unreachable code, and CVE-2025-31277 and CVE-2025-24201 as kit alternatives not used in this delivery. Do not label every flaw mentioned in a kit or a prior APT29 campaign as observed in Poisoned Source. This list does not apply to CaptiveCrunch or establish what happened in the separate Crop Up sighting.

**How to use this list:** For a mapped device, compare exposure-time MDM inventory with vendor updates and mobile threat-defense coverage. [Defender vulnerability inventory query 15](../queries/15-poisoned-source-cve-inventory-mde.kql) is an optional **current posture** check where supported. Record `affected`, `remediated`, `not applicable`, or `unknown`, with build, evidence time, and source. Zeek cannot identify an exploited CVE from a DNS, TLS, or certificate record. Even a confirmed vulnerable build and a hostname match are not proof of exploitation or data theft.
