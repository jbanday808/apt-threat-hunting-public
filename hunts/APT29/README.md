# Run the APT29 proactive threat hunt

Choose one campaign, verify log coverage, then run the read-only checks. Use only authorized records and keep results in the approved case system.

## Current public-source report

The [December 6, 2026 report](public-threat-hunt-2026-12-06.md) uses published reporting only. Internal log validation is pending; local exposure and impact have not been assessed.

| Route | First question | Start with |
| --- | --- | --- |
| **Poisoned Source** | Did a monitored mobile device contact a reported destination? | [Mobile coverage plan](public-threat-hunt-2026-12-06.md#internal-hunt-to-run-with-authorized-telemetry) · [Proactive Zeek workflow](zeek-lab-report.md) → retained DNS, proxy or mobile-protection records → [Defender check 10](queries/10-poisoned-source-mobile-ioc-matches-mde.kql) where covered |
| **CaptiveCrunch** | Did an unexpected sign-in or app change lead to unauthorized access? | [Identity and endpoint query desk](queries/README.md#3-identity-endpoint-and-impact-queries) → native identity, endpoint and workload records |
| **Crop Up** | What did the cited sighting establish? | [Public report](public-threat-hunt-2026-12-06.md#evidence-and-timeline) for context only. No campaign-specific query or indicator set is available from that sighting. |

## Evidence and validation

Use the [log-source guide](telemetry-and-log-sources.md) to identify what each source can show. Check a known source record against the SIEM copy before accepting a zero. Use the [ATT&CK mapping](mitre-attack-mapping.md) to separate a hunt lead from an observed technique. Record coverage, gaps and the next owner in the [turnover checklist](hunt-validation-checklist.md#4-conducting-a-good-turnover).

## Run in this order

1. **Define the scope.** Record authorized tenants, devices or accounts, UTC dates, and a decision owner. Choose dates from the campaign and available retention, not just the example lookback.
2. **Prove visibility.** For cloud records, start with [00: coverage](queries/00-coverage.kql) and [08: operation names](queries/08-audit-operation-inventory.kql). For Zeek, start with the [query desk coverage check](queries/README.md). A missing source or time window is a gap, not a negative result.
3. **Search the selected route.** For mobile, check off-network coverage before matching indicators. For cloud identity, run [01: sign-ins](queries/01-device-code-signins.kql) → [02: registrations](queries/02-device-registration-correlation.kql). Review [03: app changes](queries/03-application-changes.kql) → [04: workload sign-ins](queries/04-workload-signins.kql) separately. Verify identifiers and approvals with source owners; a nearby registration does not prove abuse.
4. **Check impact.** Use [06: session](queries/06-user-session-pivot.kql) and [05: mailbox audit](queries/05-mailbox-access.kql) for relevant identities. Verify the native Purview record and session context; mailbox access does not prove disclosure. For a mapped endpoint, use the [Defender walkthrough](defender-advanced-hunting.md) and check device coverage before interpreting a missing event or hash.
5. **Close or escalate.** Save original event references, coverage gaps, and your confidence. Use the [response and mitigation playbook](incident-response-and-mitigation.md) for corroborated unauthorized activity and the [report template](../../templates/incident-report.md) for the outcome.

[Full proactive hunt playbook](proactive-hunt-playbook.md) · [Windows, Sentinel, Azure CLI and Splunk setup](setup-guide.md) · [Read-only command reference](commands.md). The numbered KQL files include plain-English notes below the searches.

## Leadership briefing

Use the [public-source PowerPoint with speaker notes](APT29_Leadership_Threat_Hunt_Brief.pptx) to brief what public reporting established, what has not been checked locally, and what coverage decision is needed.

## Published indicators

Use the [CaptiveCrunch pack and query 09](iocs/README.md) or the separate [Poisoned Source pack and query 10](iocs/poisoned-source.md). The [indicator walkthrough](iocs/defender-indicator-guide.md) explains the difference between a historical search, storing Sentinel intelligence, and applying Defender endpoint policy.

## Practice and verify

- **Network:** [Offline Zeek walkthrough](zeek/) · [Worked lab report](synthetic-zeek-lab-report.md) · [Training PowerPoint](APT29_Training_Hunt_Readout.pptx). These use synthetic records only.
- **Identity:** [Inline KQL control](lab/) tests sign-in and registration matching. It does not verify tenant coverage or establish a local incident.

[Consolidated references](references.md) · [Word runbook](APT29_Threat_Hunting_Runbook.docx)
