# Run the APT29 proactive threat hunt

**Hypothesis:** An unexpected device-code sign-in or application change is followed by unauthorized device registration or successful cloud access. A hit is a lead, not proof of compromise or attribution. Use only authorized telemetry; no changes to identities or endpoints are made by these searches.

**For the complete workflow**, start with [OSINT intake through IR, incident reporting and the leadership brief](proactive-hunt-playbook.md). Use the [Zeek commands](zeek/commands.md) and [platform-by-platform query desk](queries/README.md) as you work. The [training report](training-hunt-report.md) and [PowerPoint readout](APT29_Training_Hunt_Readout.pptx) use the same synthetic evidence.

## Current public-source report

[Read the December 2026 APT29 public-source hunt report](public-threat-hunt-2026-12-06.md). It separates the November 28 sighting from the detailed mobile campaign and explains how to validate local exposure. For the mobile campaign, use the [Poisoned Source IOC pack](iocs/poisoned-source.md), [query 10](queries/10-poisoned-source-mobile-ioc-matches-mde.kql), and the report’s [mobile coverage plan](public-threat-hunt-2026-12-06.md#internal-hunt-to-run-with-authorized-telemetry). The original runbook below remains the CaptiveCrunch-informed cloud-identity hunt.

## Evidence and validation

Start with the [telemetry and log-source guide](telemetry-and-log-sources.md) for the campaign-specific search order, source coverage checks, and evidence limits.

For the network portion, use the [Zeek logs and offline walkthrough](zeek/) to follow a DNS answer into connection, TLS, HTTP, certificate, and file records.

Use the [MITRE ATT&CK mapping](mitre-attack-mapping.md) to choose evidence and distinguish hunt leads from observed techniques. Use the [validation and handoff checklist](hunt-validation-checklist.md) to record the checks, coverage gaps, and outcome.

Hand unfinished work to the next analyst using the [shift-turnover checklist and handoff template](hunt-validation-checklist.md#4-conducting-a-good-turnover).

## Run in this order

For the endpoint-first route, follow the [Microsoft Defender Advanced Hunting walkthrough](defender-advanced-hunting.md).

Start from Windows with the [complete read-only setup guide](setup-guide.md) for cloning, checking data coverage, and running the hunt in Sentinel, Defender, Azure CLI, and Splunk.

New to KQL? Open a file in the [queries folder](queries/) and scroll to the plain-English explanation at the bottom.

1. **Set scope.** Record case ID, approved tenant(s), cohort, analyst, UTC window, owners and escalation criteria. Start with 14 days and widen only with retention and authorization.
2. **Prove visibility.** Run [00: coverage](queries/00-coverage.kql) and compare native sample record IDs against the SIEM. A missing table or date is a coverage gap, not zero activity; inspect query warnings and verify connectors separately. Use [08: operation inventory](queries/08-audit-operation-inventory.kql) to confirm the tenant's action names. Track known outages and inspect ingest delay.
3. **Find identity leads.** Run [01: device-code sign-ins](queries/01-device-code-signins.kql), compare the app/user/resource with your approved baseline, then run [02: registration correlation](queries/02-device-registration-correlation.kql). The example window is 2 hours; tune it. This correlation uses the initiating user object ID and exact operation names for additions or registration. It does not count an unregister or ownership change as a registration. Validate the operation names and inspect app-initiated, atypical, and other device changes separately in native audit. A directory device object ID is not the same as deviceId or the Defender device ID.
4. **Hunt apps independently.** Run [03: app changes](queries/03-application-changes.kql). Verify changed credentials, delegated grants or app roles with owners and change records. Read nested targets/modified properties, then look up the affected service-principal object ID before running [04: workload sign-ins](queries/04-workload-signins.kql). A successful sign-in is not proof of what the app did.
5. **Check impact.** Use [06: user session pivot](queries/06-user-session-pivot.kql) and [05: mailbox audit](queries/05-mailbox-access.kql). Inspect native Purview records for application/session identifiers and Bind vs. Sync details; the mailbox query is deliberately a scoped inventory, not an attribution join. If the tenant, actor, resource and session cannot be verified, label the link unresolved. If evidence points to a host, use [07: Defender endpoint network pivot](queries/07-endpoint-network-mde.kql) and compare with EDR process history, DNS/proxy and firewall logs. Confirm OT relevance with owners before accessing OT evidence; use only approved passive records.
6. **Respond and close.** Capture evidence IDs, confidence, contrary evidence, coverage and impact. Use the [response playbook](incident-response-and-mitigation.md) for escalation and authorized containment, then finish with the [public-source report example](../../templates/incident-report.md#complete-example-apt29-informed-incident-report) or [blank template](../../templates/incident-report.md). Verify recovery and distinguish “no evidence in the reviewed scope” from “inconclusive.”

## Leadership briefing

[Public-source leadership briefing (PowerPoint, with speaker notes)](APT29_Leadership_Threat_Hunt_Brief.pptx): what the reporting established, what remains unassessed locally, and the decision to authorize a scoped internal hunt.

## Published indicators

Use the [CaptiveCrunch IOC pack and query 09](iocs/README.md) or the separate [Poisoned Source IOC pack and query 10](iocs/poisoned-source.md) as companions to the behavioral hunt, not substitutes. The [indicator walkthrough](iocs/defender-indicator-guide.md) separates searching retained logs, storing Sentinel intelligence, and setting endpoint policy.

## Practice and verify

[Run commands](commands.md) or paste a single query directly into the proper console. The [synthetic correlation test](lab/correlation-smoke-test.kql) has no tenant dependencies; compare with [expected results](lab/expected-results.csv). It must find S-021 → A-087 and discard the other tenant, the late registration, and the registration before sign-in. In a real workspace also check that legitimate onboarding has a documented explanation, that missing tables are explicitly reported, and that later ingestion does not create an apparent timeline gap. This fixture checks correlation logic only, not connectors, event names, or incident conclusions.

Sources: [APT29 ATT&CK](https://attack.mitre.org/groups/G0016/), [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs), [AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs), [AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs), [OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity), [DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table).

For sources used across the project, see the [consolidated APT29 references](references.md).
