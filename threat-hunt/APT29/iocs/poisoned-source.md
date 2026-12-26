# Poisoned Source: public indicators for the APT29-linked mobile hunt

**Source:** [Sekoia TDR, November 4, 2026](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits#iocs). Sekoia assesses the APT29 link with moderate-to-high confidence. This is a **separate campaign** from Microsoft’s CaptiveCrunch reporting. CYFIRMA’s November 28 **Crop Up** sighting is also separate in this repository: its public profile did not provide technical indicators for that sighting.

The [defanged reference CSV](poisoned-source-iocs.csv) contains **18 unique public indicators from Sekoia’s dedicated IOC tables**: 6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes. The count includes the delivery domain listed beside a lookalike site and deduplicates repeated domain references. It excludes narrative-only details outside those tables and any restricted indicators, rules, samples, or victim details. The domain dates are **creation dates reported by Sekoia**, not first-seen or last-active dates. A blank date means the table did not provide that value for the indicator.

**AndroSnitch intake checkpoint:** The exact public SHA-256 was verified in the [Sentinel indicator table](defender-indicator-guide.md#8-verify-a-standalone-androsnitch-indicator). Historical Android coverage was unavailable in the lab; [local exposure was not assessed](../../../templates/incident-report.md#december-12-follow-up-androsnitch-splunk-coverage).

**What is an Indicator of Compromise (IOC)?** An IOC is a piece of information that may be associated with a threat, such as a filename, digital fingerprint, domain name or IP address. For example, an analyst may compare recorded network activity with a published suspicious domain. A match is a lead to investigate, not proof of infection.

## Search retained records first

For patch triage and malware identification, see the [eight campaign CVEs and AndroSnitch metadata exercise](poisoned-source-cves.md). CVEs describe vulnerabilities, not indicators that a device was compromised.

1. Confirm mobile device, web proxy/DNS, and identity coverage for the approved scope before searching. Standard endpoint telemetry does not prove visibility into phones. Compare against a known record and document the oldest available date per source.
2. If Defender has relevant records, open [query 10](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) in Advanced Hunting. Run the network and file blocks separately. It compares existing records to the published indicators without contacting the destinations. Query 10 is a starting point and was not run in a live tenant.
3. For the mid-October campaign review, use approved logs retained for that period. A 30-day window on December 6 starts around November 6 and does not reach the discovery window described by Sekoia. Use an explicit UTC period and a source with verified retention if available; report a gap if it is not.
4. A DNS match is not proof of an allowed visit. A visit is not proof of successful exploitation. A file hash match is not proof the file ran, and SHA-256 may be absent from endpoint records. Do not treat an empty result as clearing unmonitored mobile devices.
5. Check any credible hit in the original logs, identify the device and user using approved records, and follow the [mobile validation and response plan](../public-threat-hunt-2026-12-06.md#internal-hunt-to-run-with-authorized-telemetry). For policy-managed indicators, see the [Defender import guide](defender-indicator-guide.md). The defanged CSV is not an upload template.

These read-only queries neither import indicators nor change Defender settings. The maintainer’s separately reported Sentinel intake is recorded in the [public-source report](../public-threat-hunt-2026-12-06.md#indicator-intake-status); it is not evidence of a local match or block.
