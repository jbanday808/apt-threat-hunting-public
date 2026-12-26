# TheHive-style hunt report: RKPRootkit on one Windows lab host

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a lab label. No production incident was confirmed; no incident severity or threat-actor attribution was assigned.

**Summary:** On **December 20, 2026 HST (December 20 UTC)**, the **Cyber Threat Hunter** found **zero exact SHA-256 matches among 21 retained Sysmon driver-load records with SHA-256**. No Event 6 rows or System Event 7045 rows were available in the scoped hour. The local Defender detection and quarantine were verified, but the corresponding records were not found in Splunk. The hunt was documented as **CAT 0: Training and Exercises**.

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## The 5 Ws

- **Who:** The Cyber Threat Hunter reviewed verified log copies. No adversary was identified.
- **What:** Search for one published driver checksum, test driver-load and service-install coverage, and compare Defender’s local records with Splunk.
- **When:** The scoped hour was **December 20, 17:30–18:30 UTC (7:30–8:30 a.m. HST)**. The 21-row checksum search covered all retained SHA-256-bearing Event 6 records in the reviewed export, not just that hour. Splunk delivery was checked separately over 24 hours.
- **Where:** One authorized Windows lab endpoint, its preserved EVTX exports and its available Splunk data. Private identifiers are omitted.
- **Why:** Determine whether a known file on disk was corroborated by a recorded driver load.

## Evidence and limits

**See the figures at the investigation steps:** [Verified EVTX review figure](../../threat-hunt/rkprootkit/README.md#step-4-cross-check-the-preserved-sysmon-and-system-logs) · [Defender and Splunk comparison figures](../../threat-hunt/rkprootkit/README.md#step-5-confirm-defender-actions-and-check-splunk-delivery)

| Check | What was found | What it means / limitations |
| --- | --- | --- |
| Exact checksum | Zero exact matches in **21** retained Event 6 records containing SHA-256. | Covers one exact file and those retained records only. |
| Driver telemetry | **0** Event 6 records in the scoped hour. | Driver-load coverage and activity in that hour were not established. |
| Service installation | **0** System Event 7045 records in the scoped hour. | Other service or driver load paths were not ruled out. |
| Local Defender | Records **3146** and **3147** confirm detection and quarantine for the Downloads copy. | Does not prove a driver load or remediation of the other path. |
| Indexed Defender | **19** Defender records in the 24-hour comparison; records **3146** and **3147** not found. | No cause for the apparent delivery gap was established. |

**Evidence timeline:** Verify offline exports → count retained driver-load records and search the full checksum → check the hour for driver-load and service-install records → compare the known Defender events with indexed telemetry.

**Disposition:** Scoped hunt closed. **High confidence** in the exact comparison for the 21 reviewed records. In-window driver loading remains **not assessed**. No compromise was confirmed. The [MITRE ATT&CK mapping](../../threat-hunt/rkprootkit/mitre-attack.md) lists techniques considered, not confirmed.

**Next action:** On a known-good system, verify Event 6 and SHA-256 collection during a fixed window of approved ordinary activity. Compare local and Splunk records by source, raw UTC and record ID. Escalate a corroborated suspicious driver load through the approved incident-response process.

**Handoff:** “No exact match in 21 retained SHA-256-bearing driver loads; none covered the scoped hour. Defender quarantined the Downloads copy locally. Two matching Defender records were not found in Splunk.”

[Hunt walkthrough](../../threat-hunt/rkprootkit/README.md) · [DFIR report](forensics-report.md) · [Malware analysis report](malware-report.md)
