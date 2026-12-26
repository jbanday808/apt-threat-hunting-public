# TheHive-style hunt report: HashWhisker on one Windows lab host

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a lab label for a proactive threat hunt on one authorized host. No incident was confirmed; no severity or attribution was assigned.

**Summary:** On **December 19, 2026 HST (December 19 UTC)**, the Cyber Threat Hunter found **zero exact matches across 1,844 indexed Windows process-start records with SHA-256**. The search covered one published HashWhisker sample on one Windows lab host. No usable connection records were found in the sources checked, so **historical contact with either reported IP was not assessed**. The hunt was documented as **CAT 0: Training and Exercises**.

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## The 5 Ws

- **Who:** The Cyber Threat Hunter reviewed the lab evidence. No user or threat actor was identified. Host and account identifiers are omitted from this public report.
- **What:** The analyst searched for one published sample checksum, checked whether logs could support a search for two reported IPs, and ran a harmless YARA negative control.
- **When:** The checksum and record count came from the same Splunk job: **December 18, 17:00 UTC to December 19, 17:41:36 UTC** (December 18, 7:00 a.m. to December 19, 7:41:36 a.m. HST).
- **Where:** One authorized Windows lab host and its indexed Sysmon records. A separate Kali check reviewed the identity of a generic `agent` process.
- **Why:** Determine whether the exact sample appeared in process-start records and whether available network logs could establish contact with either reported IP.

## Evidence and limits

| Check | What was found | What it means / limitations |
| --- | --- | --- |
| Process telemetry control | Splunk showed one intentional Notepad++ start in Sysmon Event 1 with SHA-256. Its image, PID, and creation time matched the separate memory exercise. | One delivered record does not prove continuous process or network coverage. |
| Exact checksum | Zero exact matches in **1,844** indexed process starts with SHA-256. | Covers one published file and the reviewed records only. Missing records, records without SHA-256, and alternate builds were not assessed. |
| Endpoint connections | Splunk found no Sysmon Event 3 records for the host in the check. The local Sysmon query also returned no Event 3 records in the fixed window. | Collection and filtering were not diagnosed. Zero records do not prove either address was never contacted. |
| Zeek sensor | The `index=zeek` search returned zero events in the checked window. | Other indexes, logs, and sensors were not verified. |
| YARA | The exact-file rule returned no match on the harmless control. | No HashWhisker sample was scanned or run. Positive validation and family-wide detection were not tested. |
| Kali process | The generic `agent` process resolved to GeoClue, not Ligolo. No running Ligolo agent was identified by that check. | The Ligolo binary's provenance and network history were not assessed. |
| External intelligence | Public reporting identifies `38.60.203.112:443` as the sample's configured destination and `207.148.122.97` as a separate open-directory host. Public reputation was reviewed independently. | Reputation and geolocation do not establish lab activity, compromise, or attribution. Neither IP was contacted as part of the hunt. |

**Evidence timeline:** Verify one known process start → count process records and search for the published checksum in the same Splunk job → check endpoint and Zeek connection coverage → document the evidence gaps. No security alert triggered this hunt.

**Disposition:** Scoped hunt closed. **High confidence** in the exact-checksum result for the records reviewed. Network activity was **not assessed**, not rated low risk. No incident was confirmed and no containment, eradication, or recovery was performed.

**Next action:** Make one harmless connection to an approved lab service. Check whether the same event appears locally and in Splunk or Zeek. Record the endpoint, path, event ID or identifier, UTC time, and where the event did or did not appear. Once coverage is verified, repeat the indicator search in a newly documented window. Preserve and escalate any corroborated hit under the approved response process.

**Handoff:** “No exact match in 1,844 process starts with SHA-256. The checked sources did not provide usable connection records, so historical contact remains unassessed. No incident confirmed.”

[Hunt walkthrough](../../threat-hunt/hashwhisker/README.md) · [Evidence screenshots](../../threat-hunt/hashwhisker/screenshots/README.md) · [Exact-file YARA rule](../../detection-engineering/hashwhisker/rules/hashwhisker_exact.yar) · [Separate DFIR exercise](../../digital-forensics/windows-dfir/README.md)
