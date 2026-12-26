# CaptiveCrunch indicators (APT29 / Storm-2945)

This folder covers **all 17 rows in the indicator table** of [Microsoft Threat Intelligence’s CaptiveCrunch report](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/#indicators-of-compromise) (July 31, 2026; updated October 5, 2026): **7 domains, 8 IPv4 addresses, and 2 SHA-256 hashes**. Verified against the publisher on December 6, 2026 UTC. This is not a universal list for every APT29 campaign. It does not mix in the separate Sekoia campaign.

- [Defanged CSV](captivecrunch-iocs.csv): reported first-seen dates and source on every row. The dates are when the publisher first saw the indicators, not when they last worked or when they were first seen in your environment.
- [Defender XDR read-only KQL](../../../detection-engineering/APT29/queries/09-captivecrunch-ioc-matches-mde.kql): network and file pivots. Literal values are unlinked inside the query for exact matching; do not browse or probe the infrastructure. The query uses values from the table only.
- Additional URL observations outside the publisher’s formal table are in the article’s hunting guidance. Treat a path alone as weak context and corroborate it with the host and endpoint telemetry.

**Where to put the IOCs:** Follow the [Defender and Sentinel indicator guide](defender-indicator-guide.md) for historical hunting, approved indicator import, and privacy-safe screenshots. The reference CSV above is not an import template.

**What is an Indicator of Compromise (IOC)?** An IOC is a piece of information that may be associated with a threat, such as a filename, digital fingerprint, domain name or IP address. For example, an analyst may compare recorded network activity with a published suspicious domain. A match is a lead to investigate, not proof of infection.

## Separate mobile hunt: Poisoned Source

Use the [Sekoia mobile-campaign pack](poisoned-source.md) for the November 4 investigation. Its [18 indicators](poisoned-source-iocs.csv) and [Defender query 10](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) are separate from the CaptiveCrunch set above. See the [reported Sentinel intake status](../public-threat-hunt-2026-12-06.md#indicator-intake-status). Indicator intake is not a log match or a block. No campaign-specific indicators are published for the November 28 Crop Up sighting in the reviewed CYFIRMA profile.

**Practice only:** The [training lookup](../zeek/synthetic/training-iocs.csv) is a third, synthetic list. Do not import it into production or combine it with either campaign.

## Triage a match

1. Validate connector coverage and retention. Start with 30 days and backfill toward campaign first-seen dates if retained and authorized. Use Defender XDR Advanced Hunting; check its actual retention rather than assuming the query time window provides coverage.
2. Corroborate domains with DNS/proxy/EDR and historical context. A DNS lookup is not proof of connection. Check IP ownership, service sharing, and the process behind any connection.
3. Corroborate file hashes with endpoint timeline and execution evidence. A file event is not proof the file ran. Some sensors do not populate SHA-256; check the native endpoint and file metadata.
4. Record event time, native record ID, asset, source and confidence. Confirm the evidence before proposing a scoped block. Do not automatically block or attribute an incident based on an IOC match; indicators can go stale or be reassigned. Continue the [behavior hunt](../README.md) even if every IOC search is empty.
