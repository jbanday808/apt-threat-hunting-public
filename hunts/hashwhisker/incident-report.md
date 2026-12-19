# Hunt report: HashWhisker on one Windows lab host

[Walkthrough](README.md) · [Separate DFIR exercise](../../labs/windows-dfir/README.md)

**Date:** December 19, 2026 HST. **Disposition:** Scoped hunt closed; no incident confirmed. No incident severity or compromise attribution was assigned.

**Question and scope:** Search one authorized Windows lab endpoint for one published HashWhisker sample and two reported infrastructure IPs. The checksum search and denominator came from the same Splunk job: December 18, 17:00 UTC through December 19, 17:41:36 UTC (December 18, 07:00 to December 19, 07:41:36 HST). Host and account identifiers are omitted from this public report.

| Check | Verified finding | Limit |
| --- | --- | --- |
| Process telemetry control | One intentional Notepad++ start was found in Splunk Sysmon Event 1 and matched the lab memory process by image, PID and creation time. The event included SHA-256. | This confirms one delivered event, not continuous process coverage or network coverage. |
| Exact checksum | Zero exact matches across **1,844** indexed process-start records with SHA-256 on the scoped host. | Covers the one published sample and the recorded events only. Hashless or missing events and alternate builds were not assessed. |
| Endpoint connections | No Sysmon Event 3 records were found for the host in the Splunk check. A local Event 3 query for the fixed window returned no matching events. | Cannot infer that either address was never contacted. Collection and filtering were not diagnosed. |
| Network sensor | The `index=zeek` inventory returned zero events in the checked window. | No usable Zeek coverage established. Other logs, sensors, and alternative indexes were not verified. |
| YARA | The exact-file rule completed a harmless negative control without a match. | No authorized HashWhisker sample was scanned or executed. Positive validation and family coverage were not assessed. |
| Kali agent | The generic `agent` process resolved to GeoClue; no running Ligolo agent was identified by the check. | Ligolo executable provenance and network history were not assessed. |
| External intelligence | The publisher identifies the configured server and the separate open-directory host. Public reputation was reviewed separately. | Reputation and geolocation do not establish lab activity or actor attribution. No live indicator was contacted for this hunt. |

**Confidence:** High that the specific Splunk search returned no exact match in the counted records. Network exposure is **not assessed**, not “low risk.” No containment, eradication, or recovery was performed or warranted by the findings.

**Next action:** Verify one harmless, authorized connection locally and in Splunk or Zeek. Record which endpoint/path, event ID, timestamp and source showed it, and which did not. Only then repeat the network indicator search in a newly documented window. Preserve any corroborated hit and use the approved incident-response process.

**Handoff:** “No exact match in 1,844 process starts with SHA-256. Network records were unavailable in the tested sources; no conclusion about historical contact. No incident confirmed.”
