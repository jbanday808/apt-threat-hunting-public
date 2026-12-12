# Run the APT29 proactive threat hunt

**Status:** Public-source review complete. Internal log validation is pending. Local exposure and impact have not been assessed.

## Current public-source report

The [public report](public-threat-hunt-2026-12-06.md) explains what was reviewed. Pick **one** campaign before searching.

| Route | What to check first |
| --- | --- |
| **Poisoned Source** | Verify mobile DNS or web coverage, including off-network devices. Then use the [campaign pack](iocs/poisoned-source.md) and [Zeek workflow](zeek-lab-report.md). |
| **CaptiveCrunch** | Check authorized identity and directory audit records first. Keep its [indicators](iocs/README.md) separate. |
| **Crop Up** | Use as public intelligence context only. The cited sighting doesn't supply a campaign query or indicator set. |

## Run in this order

### 1. Open the hunt and set scope
Record the question, approved assets and sources, time window in UTC, owner, and how much history is available.

### 2. Choose the search platform
Use the [setup guide](setup-guide.md) to get started. Open the [query desk](queries/README.md) for the applicable SPL or KQL; use the [Defender walkthrough](defender-advanced-hunting.md) for authorized endpoint records.

### 3. Verify coverage before matching
Find a known benign event in the native source and in the SIEM. Record missing dates, assets, and fields. Windows or Sysmon data alone does not cover mobile browsing.

### 4. Search one campaign
Use only the matching campaign's queries. For Poisoned Source, start with mobile DNS or web records. For CaptiveCrunch, start with identity and audit records, then follow the applicable endpoint or workload pivots. Don't visit, resolve, or probe indicators.

### 5. Check the original evidence and possible impact
Corroborate a lead with an independent source. A DNS lookup doesn't establish a visit, a sign-in doesn't establish mailbox access, and an indicator match doesn't establish compromise or attribution.

### 6. Choose a disposition and hand off
Use **no matches in records reviewed** only when coverage was verified. Use **not assessed** or **inconclusive** when essential records are missing. Give each open lead an owner, next update, and decision point. See the [turnover checklist](hunt-validation-checklist.md#4-conducting-a-good-turnover) or [incident report template](../../templates/incident-report.md#blank-template).

## Practice and verify

Start with the [synthetic SOC case](../../labs/soc-escalation/README.md), [offline Zeek exercise](zeek/), or [Splunk and Jira walkthrough](beginner-hunt-and-jira.md). Practice results are not evidence of local exposure.

## Evidence and validation

[Full hunt playbook](proactive-hunt-playbook.md) · [Telemetry and evidence limits](telemetry-and-log-sources.md) · [ATT&CK mapping](mitre-attack-mapping.md) · [Incident response](incident-response-and-mitigation.md) · [Sources](references.md)

## Leadership briefing

[Open the PowerPoint](APT29_Leadership_Threat_Hunt_Brief.pptx). Lead with what was verified, what remains unknown, and the decision needed.

## Published indicators

[Poisoned Source](iocs/poisoned-source.md) · [CaptiveCrunch](iocs/README.md) · [Handling indicator data](iocs/defender-indicator-guide.md)
