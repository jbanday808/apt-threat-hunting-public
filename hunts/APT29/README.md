# Run the APT29 proactive threat hunt

**Hunt status:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

Start with published intelligence, choose **one** campaign, and verify that approved logs cover the devices and dates you care about. These are read-only checks. An indicator match is a lead, not proof of compromise or attribution.

| If you want to… | Start here |
| --- | --- |
| Read what was actually reviewed | [December 6, 2026 public-source report](public-threat-hunt-2026-12-06.md) |
| Run an authorized hunt | [Follow the steps below](#run-in-this-order) |
| Practice without internal logs | [Start with a synthetic exercise](#practice-and-verify) |
| Brief a decision or hand off findings | [Leadership briefing](#leadership-briefing) · [Report template](../../templates/incident-report.md#blank-template) |

## Current public-source report

The [December 6 report](public-threat-hunt-2026-12-06.md) documents the **public review only**. It did not inspect internal network, mobile, identity or endpoint logs.

| Route | Question to test | Start with |
| --- | --- | --- |
| **Poisoned Source** | Did a monitored phone contact a reported destination? | [Public-source hunt walkthrough](training-hunt-report.md) · [Proactive Zeek workflow](zeek-lab-report.md). Check mobile DNS, proxy, VPN or mobile protection coverage before matching. |
| **CaptiveCrunch** | Did an unexpected device-code sign-in or app change lead to unauthorized access? | [Identity and endpoint query desk](queries/README.md#3-identity-endpoint-and-impact-queries). Check Entra sign-ins and audit before moving to endpoint or workload records. |
| **Crop Up** | What does the public sighting establish? | [Evidence and timeline](public-threat-hunt-2026-12-06.md#evidence-and-timeline). The cited sighting is context only; it does not supply a campaign-specific query or indicator pack. |

## Run in this order

### 1. Open the hunt and set scope

Create a hunt record in the approved case system. Record the campaign, approving authority, analyst and decision owner, tenant/workspace, authorized device or user groups, allowed sources, exact UTC dates and next update. Use activity dates from the publisher and check retention instead of assuming the example lookback covers the campaign.

**Before moving on:** You should be able to finish this sentence: “I’m checking **[behavior]** in **[approved group]** during **[UTC window]** to decide **[next action]**.”

### 2. Choose the search platform

Open the [setup guide](setup-guide.md) if you need to clone the repo or find the console. Run one search at a time and use the matching data environment:

| Your records are in… | Open… | First coverage check |
| --- | --- | --- |
| **Sentinel / Log Analytics** | **Logs** in the approved workspace | [00: cloud logging](queries/00-coverage.kql) and [08: operation names](queries/08-audit-operation-inventory.kql), or [11: Zeek coverage](queries/11-zeek-coverage.kql) if Zeek data is mapped |
| **Splunk** | **Search & Reporting** in the authorized index | [Zeek coverage SPL](queries/zeek-coverage.spl) or [cloud log checks](queries/cloud-pivots-spl.md#1-establish-coverage-and-identify-a-successful-device-code-sign-in) |
| **Defender XDR** | **Investigation & response → Hunting → Advanced hunting** | [Known-device visibility check](defender-advanced-hunting.md#3-prove-visibility-before-looking-for-indicators) |

The [Query Desk](queries/README.md) explains which fields to set and what each result means. Sentinel and Defender use different tables. The KQL and SPL files have plain-English notes below the searches.

### 3. Verify coverage before matching

1. Find a known native event for the approved device, user or source and verify its indexed copy. Check the identifier, source, timestamps and required fields.
2. Write down which UTC dates, apps, devices and network paths you can actually see. For mobile, confirm whether the relevant browser used a resolver, proxy, per-app VPN or mobile protection service while off-network. A Windows endpoint result does not cover phones.
3. Note missing tables, devices, dates, hashes, permissions or delayed events. Treat missing coverage as **inconclusive for that scope**, not as no matches.

### 4. Search one campaign

- **Poisoned Source:** Start with authorized mobile DNS or web records. In Zeek, run coverage → typed indicator matches → evidence pivot. Where Defender has relevant telemetry, run [10: Poisoned Source matches](queries/10-poisoned-source-mobile-ioc-matches-mde.kql), one network or file block at a time. An indicator stored in threat intelligence does not run a search or populate a Sentinel watchlist.
- **CaptiveCrunch:** Run [01: device-code sign-ins](queries/01-device-code-signins.kql) → [02: registrations](queries/02-device-registration-correlation.kql). Use the same Entra tenant and initiating user ID; verify the registration and approval in native records. For app changes, run [03: app changes](queries/03-application-changes.kql) → [04: workload sign-ins](queries/04-workload-signins.kql) separately, using the affected service-principal object ID. Use [09: CaptiveCrunch matches](queries/09-captivecrunch-ioc-matches-mde.kql) for covered endpoint records, with network and file blocks run separately.

**Before moving on:** Save the query revision, parameters, filters, and original record IDs for any lead. Count matching fields separately from distinct events, devices and users.

### 5. Check the original evidence and possible impact

- For a **network lead**, verify the client, event time, hostname and outcome in the original record. Check whether the traffic was allowed, blocked or merely resolved in DNS. A shared IP does not identify a site or device.
- For an **identity or mailbox lead**, use [06: session records](queries/06-user-session-pivot.kql) and [05: mailbox audit](queries/05-mailbox-access.kql) when in scope. Check the acting user or app, native Purview records, and Bind versus Sync. A sign-in is not mailbox access; mailbox access is not proof of disclosure.
- For a **file or endpoint lead**, map the Defender for Endpoint device ID before using [07: device network](queries/07-endpoint-network-mde.kql) or [14: process image](queries/14-process-execution-mde.kql). A file hash match alone does not show execution. For mobile patch triage, [15: vulnerability inventory](queries/15-poisoned-source-cve-inventory-mde.kql) helps with current posture; verify historical builds separately.

### 6. Choose a disposition and hand off

| Evidence available | What to report |
| --- | --- |
| Public sources only; no local logs searched | **Not assessed** |
| Required dates, devices or sources unavailable | **Inconclusive** for that scope |
| Verified coverage and no hits | **No matches in the records reviewed** |
| A credible hit still needs corroboration | **Lead requiring validation** |
| Corroborated unauthorized activity | **Escalate through incident response** |

Use the [report template](../../templates/incident-report.md) and [shift-turnover checklist](hunt-validation-checklist.md#4-conducting-a-good-turnover). Include a named owner, next UTC checkpoint, and what would change the conclusion. For corroborated unauthorized activity, follow the [response and mitigation playbook](incident-response-and-mitigation.md). Keep raw logs, private identifiers and production case artifacts out of GitHub.

## Evidence and validation

Use the [log-source guide](telemetry-and-log-sources.md) to check what each source can show, the [ATT&CK mapping](mitre-attack-mapping.md) to separate a hypothesis from observed behavior, and the [full playbook](proactive-hunt-playbook.md) for evidence, reporting and decision checkpoints. A native log and its SIEM copy are one source, not two independent observations.

## Leadership briefing

Use the [public-source PowerPoint with speaker notes](APT29_Leadership_Threat_Hunt_Brief.pptx). Lead with what was verified, what is not assessed locally, and the decision needed now. For this review, the decision is to assign an owner and verify mobile/network coverage for a scoped internal search, not to declare or close a local incident.

## Published indicators

| Campaign | Pack | How to use it |
| --- | --- | --- |
| **Poisoned Source** | [18 published indicators](iocs/poisoned-source.md): 6 domains, 3 IPv4, 9 SHA-256 | Use the mobile route. Review [the CVE and patch guide](iocs/poisoned-source-cves.md) separately. |
| **CaptiveCrunch** | [17 published indicators](iocs/README.md): 7 domains, 8 IPv4, 2 SHA-256 | Use the cloud identity and endpoint route. Do not mix packs. |

The [indicator walkthrough](iocs/defender-indicator-guide.md) covers three different actions: searching retained logs, storing threat intelligence, and applying an approved endpoint policy. Do not visit or probe any listed destination.

## Practice and verify

- **Identity first:** Open the [inline KQL exercise](lab/) and compare with the one expected sign-in/registration pair, **S-021 → A-087**.
- **Network first:** Use the [offline Zeek walkthrough](zeek/) and [worked lab report](synthetic-zeek-lab-report.md). The fixture contains **12 source records** and **9 matching fields**. The [training PowerPoint](APT29_Training_Hunt_Readout.pptx) uses the same synthetic results.

A passing exercise checks only the sample logic. It does not establish internal coverage, campaign activity, or a confirmed incident.

[Read-only commands](commands.md) · [Consolidated references](references.md) · [Word runbook](APT29_Threat_Hunting_Runbook.docx)
