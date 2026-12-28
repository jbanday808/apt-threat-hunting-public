# APT29 proactive threat hunt

**What is proactive threat hunting?** Proactive threat hunting means actively searching security records for possible threats instead of waiting for an alert. For example, an analyst can review unusual sign-ins to determine whether an account may have been accessed without permission. Findings must be supported by evidence.

**What is APT29?** APT29 is a threat group described in public cybersecurity reporting. For example, published reports may associate different campaigns with a suspected group. This guide keeps reported campaign behavior separate from local lab findings and attribution.

## Case overview

- **Goal:** Turn public APT29 reporting into defensive searches and check whether the lab has the logs to support them.
- **Setup:** Public reporting plus authorized Splunk and Sentinel lab data. Synthetic or manually imported controls are separate from historical logs.
- **What you did:** [Choose a route](#start-here), verify coverage, and use the linked SPL or KQL searches only on approved data.
- **What you found:** The public-source review is complete. Some lab controls passed; local exposure and impact were not assessed. [Report](public-threat-hunt-2026-12-06.md)
- **What you’d do differently:** Verify campaign-window data and match a known source event to the SIEM before interpreting a negative result.

**Hunt status:** Public-source review complete. Local exposure and impact have not been assessed.

New to the case? Pick the public-report or lab route below. Do not treat results from the practice data as findings about your own environment.

## Tools and software used

| Tool | What it does | Role in this guide |
|---|---|---|
| Public threat reporting | Describes reported security events. | Choose a campaign and identify defensible leads. |
| Microsoft Entra ID / Defender / Sentinel | Provide identity and security records and search tools. | Check documented identity visibility and use approved query templates. |
| Splunk / SPL | Searches and summarizes collected logs. | Review authorized records and validate synthetic controls. |
| Zeek | Produces network metadata from packet records. | Practice correlation using synthetic or existing records. |
| MITRE ATT&CK | Describes known attacker behaviors. | Map evidence cautiously; public reporting is not local confirmation. |

## Start here

| Goal | Open |
| --- | --- |
| Review the findings | [Public-source report](public-threat-hunt-2026-12-06.md) · [Leadership briefing](deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx) |
| Run a read-only hunt | [Full playbook](proactive-hunt-playbook.md) · [SPL and KQL query desk](../../detection-engineering/APT29/queries/README.md) |
| Learn SPL from scratch | [Step-by-step Splunk threat hunt](beginner-spl-walkthrough.md) |
| Practice or set up a lab | [Setup guide](setup-guide.md) · [Offline Zeek lab](zeek/) · [Jira practice](beginner-hunt-and-jira.md) |
| Fix Splunk forwarding | [Troubleshooting runbook](../../troubleshooting/threat-hunt/APT29/troubleshooting-runbook.md) |
| Browse supporting materials | [Reference library](reference/README.md) · [Word and PowerPoint files](deliverables/) |

## Run in this order

1. **Scope one campaign.** For [Poisoned Source](iocs/poisoned-source.md), start with mobile DNS or web coverage. For [CaptiveCrunch](iocs/README.md), start with identity and directory audit records. Crop Up remains public context only.
2. **Prove coverage.** Record authorized assets, sources, UTC dates and gaps. Match a known benign event in the original source and SIEM. A Windows record or a manually imported phone record cannot establish historical mobile coverage.
3. **Search and corroborate.** Search approved logs and validate leads against original records and an independent source. Do not contact published indicators. A match is a lead, not proof of compromise or attribution.
4. **Report and hand off.** Say “no matches in records reviewed” only after verifying coverage. Otherwise record “not assessed” or “inconclusive,” with an owner and next check. Keep real evidence out of GitHub.

## Recorded lab checkpoints

**December 12 lab checkpoint:** Windows DNS delivery and one [controlled handset DNS capture and manual Splunk import](beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it) were verified. The three-row hostname test passed. Continuous handset collection and campaign-window coverage were not verified. See the [case handoff](../../templates/incident-report.md#december-12-follow-up-handset-dns-lab-validation).

**Poisoned Source / AndroSnitch update (December 12, 2026 HST):** Splunk returned no searchable events for October 10 through November 4 UTC, and no separate historical Android telemetry was available. **Local exposure was not assessed.** A two-row synthetic SHA-256 comparison passed; it was not a detection. See the [Splunk exercise](beginner-spl-walkthrough.md#8-androsnitch-coverage-and-sha-256-practice) and [case disposition](../../templates/incident-report.md#december-12-follow-up-androsnitch-splunk-coverage).

**AndroSnitch intake verification:** The exact public SHA-256 returned a non-deleted `ThreatIntelIndicators` row. That confirms a queryable intelligence record, not a device sighting, detection, or block. See the [indicator setup and verification](iocs/defender-indicator-guide.md#8-verify-a-standalone-androsnitch-indicator) and the [sanitized screenshots](assets/defender/README.md#androsnitch-and-hunt-coverage).

**Separate CaptiveCrunch identity track:** Entra sign-ins were visible at the source, but the initial workspace checks found none. Diagnostic export was configured and P2 activated; the next step is to match a benign post-setup sign-in in Sentinel. [Use the beginner walkthrough](beginner-sentinel-identity-lab.md).
