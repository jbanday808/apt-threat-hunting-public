# Where to use the APT29 indicators in Microsoft Defender

The [CaptiveCrunch reference CSV](captivecrunch-iocs.csv) contains **17 published indicators: 7 domains, 8 IPv4 addresses, and 2 SHA-256 file hashes**. It is a defanged research list, not a Defender or Sentinel import template. The screenshots are walkthrough examples, not evidence of a completed upload. The repository maintainer’s reported intake of the separate Poisoned Source indicators is recorded in the [public hunt report](../public-threat-hunt-2026-12-06.md#indicator-intake-status).

For the **separate mobile hunt**, use the [Poisoned Source IOC pack](poisoned-source.md) and [query 10](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql): 6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes. Keep the two campaigns in separate searches and approved batches. [Sections 2–3](#2-hunt-for-all-17-in-retained-logs) use **CaptiveCrunch** for historical searching and the optional Endpoint policy example. [Sections 5–7](#5-add-a-new-indicator-in-intel-explorer) use **Poisoned Source** to demonstrate Sentinel intelligence entry through Intel explorer.

**What is an Indicator of Compromise (IOC)?** An IOC is a piece of information that may be associated with a threat, such as a filename, digital fingerprint, domain name or IP address. For example, an analyst may compare recorded network activity with a published suspicious domain. A match is a lead to investigate, not proof of infection.

**What is Defender Advanced Hunting?** It is a search tool in Microsoft Defender that helps analysts examine available security records. For example, an analyst can check whether a recorded program started or a sign-in appeared during a particular period. Missing records must be treated as a visibility limitation.

## 1. Start in the right portal

If you have both Azure Home and Advanced Hunting open, switch to the **Advanced hunting** tab in the [Microsoft Defender portal](https://security.microsoft.com).

![Browser tabs showing Azure Home and Microsoft Defender Advanced Hunting](../assets/defender/01_azure-and-defender-tabs.png)

| What you want to do | Where to go | Effect |
| --- | --- | --- |
| Look for the 17 indicators in past events | **Investigation & response → Hunting → Advanced hunting** | Read-only search against retained logs. No upload or policy change. |
| Compare Zeek events with a Sentinel lookup | [Sentinel watchlist for query 12](../../../detection-engineering/APT29/queries/README.md#2-sentinel--log-analytics-zeek-json) | Separate CSV lookup for matching. An Intel explorer or STIX import does not populate it. |
| Manage indicators for Defender for Endpoint | **Settings → Endpoints → Indicators**, under **Rules** | Creates or changes indicator policy for supported, in-scope devices. |
| Look up a campaign or manage Sentinel intelligence | **Threat intelligence → Intel explorer** | Searches intelligence and can manage Sentinel indicators when enabled and authorized. It does not by itself block anything in Defender for Endpoint. |

**Recommended first step:** Run the historical search. Then decide, with the security owner, which indicators are still appropriate for ongoing monitoring or a policy change. A public list is not a recommendation to block every entry.

## 2. Hunt for all 17 in retained logs

![Defender navigation showing Investigation & response, Hunting, and Advanced hunting](../assets/defender/02_advanced-hunting-navigation.png)

1. Open **Advanced hunting → New query** in Advanced mode. Confirm tenant, authorized devices and search window. Start with the [known-device visibility check](../reference/defender-advanced-hunting.md#3-prove-visibility-before-looking-for-indicators).
2. Open [Defender query 09](../../../detection-engineering/APT29/queries/09-captivecrunch-ioc-matches-mde.kql). Run **Block 1** for seven domains and eight IP addresses against network records. In a separate tab, run **Block 2** for two hashes against file records. The query includes the values already; there is nothing to import or visit.
3. Use **Run query**. For this read-only route, do not use **Create detection rule** or **Create summary rule**. Set the time picker to cover the query window where data is retained, rather than leaving it at **Last 7 days**.

![Advanced Hunting toolbar showing Run query and the time-range picker](../assets/defender/03_advanced-hunting-query-toolbar.png)

4. Open **Results**, not **Query history**. A shared or reassigned destination can generate a benign match, and a file hash match does not establish execution. Check the event action, process, timestamp and device. If SHA-256 isn’t populated, say that the file search did not cover those records.

![Advanced Hunting tabs showing Results, Query history, and Getting started](../assets/defender/04_advanced-hunting-results-tabs.png)

## 3. Add or import approved indicators in Defender for Endpoint

Use this path only when your change process authorizes a policy update. Check the tenant, administrative permissions, platform support, the intended device group and any required Defender features with the owner before making changes.

1. Go to **Settings → Endpoints → Indicators** under **Rules**.
2. Select the relevant tab. For individual entries choose **Add item**. For a batch choose **Import** and download the **sample CSV** offered by the portal.
3. Convert a working copy of the research list to the live Defender template. Preserve the downloaded headers. Enter normal indicator values, not defanged text: replace `[.]` with a dot for domains and IPs; keep SHA-256 values as the original 64 hexadecimal characters. Do not paste them into your browser’s address bar.
4. Prepare batches by indicator type:

   | Indicator count | Defender tab | Type name in the documented CSV schema |
   | ---: | --- | --- |
   | 7 | URLs/Domains | `DomainName` |
   | 8 | IP addresses | `IpAddress` |
   | 2 | File hashes | `FileSha256` |

5. Set an approved title, source/description, expiry, action and device scope for each item. For a monitoring-first rollout, use **Audit** and enable **Generate alert** where that combination is supported and approved. Review potential shared infrastructure and false positives before considering blocks. For file or network enforcement, confirm the feature, device and protection requirements in Microsoft’s platform guidance.
6. Review the batch before submitting. Use **Import → Choose file → Import** for each approved file and check import errors or duplicates. Verify the displayed indicator value, action, expiry, alert setting, and device scope. Use approved benign testing and the owner’s rollback process; don’t connect to a listed destination or run a matching file to test coverage.

References: [Defender Endpoint import and supported fields](https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage), [IP and domain prerequisites](https://learn.microsoft.com/en-us/defender-endpoint/indicator-ip-domain), and [file indicator requirements](https://learn.microsoft.com/en-us/defender-endpoint/indicator-file).

## 4. Find the right place from Threat intelligence overview

If your current screen is **Threat intelligence → Overview**, select **Intel explorer** in the same menu to look up a campaign, domain, or hash. The new Defender navigation groups those two pages together. The crop below shows the menu only, not an active IOC import.

![Current Microsoft Defender menu showing Threat intelligence with Overview and Intel explorer](../assets/defender/05_threat-intelligence-navigation.png)

![Microsoft Defender Intel explorer with Indicators selected and the New and Import controls visible](../assets/defender/06_intel-explorer-indicators.png)

*This cropped Defender screenshot shows **Threat intelligence → Intel explorer → Indicators** and the **New** and **Import** controls. The browser details, indicator counts, and records are omitted. The Import menu is closed; this is not evidence of a completed import.*

- **Research an indicator:** In **Intel explorer**, use the search field inside Defender. A result from an intelligence source is not a match in your organization's telemetry. Use **Advanced hunting** for that check.
- **Add one Sentinel intelligence object, if authorized:** Open **Intel explorer → Indicators → New** and follow the screenshot walkthrough for [IPv4 addresses](#5-add-a-new-indicator-in-intel-explorer), [domain names](#6-add-domain-indicators-in-intel-explorer), or [SHA-256 hashes](#7-add-sha-256-indicators-in-intel-explorer). This workflow depends on the connected Sentinel workspace and permissions. Microsoft documents the [current Intel explorer navigation and creation workflow](https://learn.microsoft.com/en-us/defender-xdr/threat-intelligence-explorer#create-a-stix-object).
- **Bulk-import Sentinel intelligence, if authorized:** On the **Indicators** tab, open **Import**. If **Import using a file** is available, select it, confirm the authorized Sentinel workspace, and download the Sentinel file template. [Microsoft’s bulk-file instructions](https://learn.microsoft.com/en-us/azure/sentinel/indicators-bulk-file-import?tabs=defender-portal#select-an-import-template-for-your-threat-intelligence) also show a Sentinel menu path that may not appear in the newer Defender layout. If the Import control or file option is missing, check workspace onboarding, the Threat Intelligence solution, and permissions with the workspace owner; don't substitute **Watchlist** or the Defender Endpoint import page.
- **Set endpoint indicator policy:** Use **Settings → Endpoints → Indicators**, not **Overview** or **Intel explorer**. See [Microsoft's Endpoint indicator management guide](https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage).

The **Threat Intelligence Briefing Agent** card is separate from these workflows. Its availability is not a test of Advanced Hunting permissions or of whether you can manage indicators. The public screenshots do not show anyone’s tenant settings, query results, or a successful import.

## 5. Add a new indicator in Intel explorer

This example uses the **three published IPv4 addresses** in the [Sekoia Poisoned Source IOC list](poisoned-source-iocs.csv). It creates a Sentinel threat intelligence record from the Microsoft Defender portal, not a Defender for Endpoint block or an alert rule. Check that you're in the approved Sentinel workspace and have permission to add indicators. The screenshots show the form before submission.

### Step 1: Enter the values and choose how they match

1. Open **Threat intelligence → Intel explorer → Indicators → New**.
2. Set **Object type** to **Indicator** and use **Pattern builder**. Choose **IPv4 address** and enter one address using ordinary dots. Use **New observable** for each additional address. Use the appropriate observable type for a domain, URL, or file hash instead of reusing IPv4.
3. For the grouped example, name it `Poisoned Source: IPv4 Indicators`. Choose **Malicious activity** for these published campaign indicators. Leave **Kill chains** blank unless your team has a supported mapping to record.
4. **Select Any of** if any one address should be enough. Check that the generated preview shows **OR**. **All of** generates **AND** and requires all listed clauses to match; it does not mean “track each of these separately.” For independent expiry, tagging, or per-IP analytics, create one indicator per IP instead. Validate that your intended analytics rule supports the pattern before relying on grouped indicators for alerting.

> **Before you save:** This screenshot shows **All of** selected. Change it to **Any of** for the grouped example above.

![New TI object form with three IPv4 values and the All of and Any of controls](../assets/defender/07_new-indicator-pattern.png)

### Step 2: Set the validity and credit the source

| Field | What to enter |
| --- | --- |
| **Valid from / Valid until** | Use your approved monitoring window. The screenshot shows a 30-day example, not the campaign's dates or a recommended expiry for all indicators. Confirm the time zone and record the window in UTC for your case notes. |
| **Source** | Keep the portal default if it records how the indicator was created. Credit the original publisher in **Description**. |
| **Created / Modified** | Keep the portal defaults for a new record. These are object timestamps, not first-seen dates. |
| **Created by reference** | Leave blank unless your team requires an approved identity reference. |
| **Description** | `IPv4 addresses from Sekoia’s Nov. 4, 2026 Poisoned Source report. Public threat intelligence for hunting. No local sightings verified.` |
| **Tags** | Optional: `poisoned-source`, `public-intel`, `ipv4`. |

![New TI object form showing validity dates, source, description and tags](../assets/defender/08_new-indicator-validity.png)

### Step 3: Review the sharing label and save

1. Leave **Revoked** unchecked for a new active indicator. Keep **Confidence → Is null** unless you have a supported numeric score. Leave **Severity level** blank if allowed; a source-reported indicator is not an incident severity.
2. Use **White** (the legacy label for **TLP:CLEAR**) only if the source permits public sharing, the record contains no restricted details, and your policy allows it. Keep **Target reference** blank unless you have a verified related intelligence object to link.
3. Review the selected workspace, values, generated pattern, dates, and description. **No conflict found** is a form check, not confirmation that the indicator was saved or seen in your logs. Select **Add** only when approved.
4. Return to **Indicators**, refresh after a few minutes if needed, and search for the name. Open the saved object and verify its source context, validity and pattern. For a read-only check against retained endpoint records, run [Poisoned Source query 10, Block 1](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql). An intelligence entry is not a local sighting, alert, or block.

![New TI object review showing confidence, traffic light protocol, severity, an unselected target and the Add button](../assets/defender/09_new-indicator-review.png)

References: [Microsoft: create a STIX object](https://learn.microsoft.com/en-us/defender-xdr/threat-intelligence-explorer#create-a-stix-object), [Microsoft: match indicators against logs](https://learn.microsoft.com/en-us/azure/sentinel/use-threat-indicators-in-analytics-rules), and [FIRST: Traffic Light Protocol](https://www.first.org/tlp/).

## 6. Add domain indicators in Intel explorer

Use this example for the six published domain indicators in the [Sekoia Poisoned Source IOC list](poisoned-source-iocs.csv). The screenshots show a draft, not a completed import or a match in local logs.

### Step 1: Enter one hostname per row

1. In the approved Defender workspace, go to **Threat intelligence → Intel explorer → Indicators → New**. Select **Indicator** and **Pattern builder**.
2. Select **Domain name**. Add one hostname per row using **New observable → Domain name**. Preserve the full hostname, including any subdomain. Use ordinary dots, without `https://`, paths, or wildcards. Enter these values in Defender only; don't open them in a browser.
3. For this group, use **Name:** `Poisoned Source: Domain Indicators` and **Indicator types:** **Malicious activity**. This labels the published intelligence, not an incident in your organization.

The first screenshot shows **four of the six** hostnames and has **All of** selected. To cover the full published set, check all six values below, then select **Any of** and confirm the preview uses **OR** so any single hostname can match. If you need per-domain expiry or your analytics rule doesn't support a grouped pattern, create one indicator per hostname.

```text
theowo[.]club
static.flux-telemetry[.]com
america250[.]holiday
adsprism-stat[.]com
edge-ord.clouds-stacks[.]com
ad.starx-net[.]com
```

![Defender Pattern builder with four domain rows and the All of and Any of controls](../assets/defender/10_domain-indicator-pattern.png)

### Step 2: Record the source and validity window

- **Valid from / Valid until:** Use the approved monitoring window. The screenshot's 30-day window is an example, not the campaign timeline.
- **Source:** Keep **Microsoft Sentinel** if that's the portal default. Credit Sekoia in **Description**: `Domains from Sekoia’s Nov. 4, 2026 Poisoned Source report. Public threat intelligence for hunting. No local sightings verified.`
- Leave **Created** and **Modified** at their defaults. Optional tags: `poisoned-source`, `public-intel`, `domain`.

![Defender domain indicator form showing name, validity dates, source and description](../assets/defender/11_domain-indicator-validity.png)

### Step 3: Review, save and verify

Leave **Revoked** unchecked. Keep **Confidence → Is null** unless you have a supported numeric score. Leave **Severity level** and **Target reference** blank unless your workflow requires them and you have evidence to fill them. Use **White** (the legacy label for **TLP:CLEAR**) only when the source and your policy allow public sharing and the record contains no restricted details.

Confirm the workspace, hostnames, **OR** pattern and dates. Select **Add** only in the authorized workspace, then reopen the entry from **Indicators** to verify it was saved. **No conflict found** is a form check, not proof of a saved indicator or a local sighting. Saving this record doesn't block the domains. To search retained endpoint telemetry without importing anything, use [Poisoned Source query 10, Block 1](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql).

![Defender domain indicator review showing confidence, sharing label, severity, relationship fields and Add](../assets/defender/12_domain-indicator-review.png)

## 7. Add SHA-256 indicators in Intel explorer

Use the nine published SHA-256 values in the [Sekoia Poisoned Source IOC list](poisoned-source-iocs.csv). This creates intelligence records in Sentinel through Microsoft Defender; it does not block files. The screenshots show the form before saving, not an import result.

### Step 1: Add the hashes in two groups

1. In the approved workspace, go to **Threat intelligence → Intel explorer → Indicators → New**. Select **Indicator → Pattern builder → File**, and choose **SHA-256** for **Hash type**.
2. Paste one complete, 64-character value per **Hash** field. In the screenshot, **New observable** is disabled after five rows. Use two records: `Poisoned Source: SHA-256 (1 of 2)` for the first five and `Poisoned Source: SHA-256 (2 of 2)` for the last four.
3. Set **Indicator types** to **Malicious activity**. Select **Any of** for each group and verify the preview uses **OR**. The screenshot shows **All of** selected; change it before saving so any one listed hash can match.

![New TI object with five SHA-256 file rows and the All of and Any of controls](../assets/defender/13_sha256-indicator-pattern.png)

**Group 1 (five hashes):**

```text
a7d2493df00565c21587b0cad2a9fe7ca1e5590acf796da6e499be0ffde44cc3
bee3e014e3df87ddce0250b0985b87f6868a427a7b650a74b7ffedb9d57f3088
c170fda024183645c0aa681149304e50506509c3498bb6b9a5f5ced6aa73e5fa
2ffb35e3f9e55286a930fb887e73764a913166648135fe0ca7551736d97d7bfa
69b6cb327a4d5da99399718f6a66f84de69f89425b0a31f2dcee0682f811596f
```

**Group 2 (four hashes):**

```text
29d283ebd08d0cd3b2e6f4a67718d3d6e7a6be01d0613d716bce218dba57a928
06c17b31d36838f3d29044784aa047d5c2d9174d3356c1211cf25f9df677445f
183d62d682aea8018491c8559544e8d6a9ab0e1abd05ecbb6c97daa4f438d2b8
387a7fb768db1350a9788d9704e7a72abe07152734e0ff026af72b417e36268c
```

**Group 2 screenshot:** The draft below shows five rows because the first row (starting with `69b6cb32`) repeats the last hash in Group 1. Remove that row using its trash icon, leaving the four hashes listed above. Then change **All of** to **Any of** and confirm the preview uses **OR** before saving.

![Group 2 draft showing the duplicated first SHA-256 row and All of selected before correction](../assets/defender/14_sha256-indicator-group2-pattern.png)

If the intended analytics rule doesn't support a grouped pattern, or you need separate expiry dates, use one record per hash and validate matching in the approved workspace.

### Step 2: Set the dates, review and verify

- Use the approved **Valid from / Valid until** window. The screenshot shows a 30-day example; these are not the campaign dates. Keep the default **Source** if it reads **Microsoft Sentinel** and credit the original publisher in **Description**: `SHA-256 hashes from Sekoia’s Nov. 4, 2026 Poisoned Source report. Public threat intelligence for hunting. No local sightings verified.`
- Keep **Confidence → Is null** checked unless you have a supported score. Leave **Revoked** unchecked. Leave **Severity level** and **Target reference** blank unless required and supported by evidence. Use **White** (the legacy label for **TLP:CLEAR**) only if the source and your policy permit public sharing and the record has no restricted details.
- Select **Add** only in the approved workspace. Reopen both objects from **Indicators** and verify the five and four values, their **OR** patterns, and the validity window. **No conflict found** is a form check, not proof of a saved object or a local match.

![SHA-256 indicator review showing dates, source, confidence, sharing label and the Add button](../assets/defender/15_sha256-indicator-review.png)

![Group 2 draft review showing validity dates, public-source description, sharing label and Add](../assets/defender/16_sha256-indicator-group2-review.png)

*Group 2 review before submission. Reopen the saved record to verify it contains four unique hashes and the correct matching logic.*

To look for the hashes in retained endpoint logs without saving indicators, use [Poisoned Source query 10, Block 2](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql). A matching file record alone doesn't prove execution; records missing SHA-256 are outside the file search's coverage.

## 8. Verify a standalone AndroSnitch indicator

Use this for the one public AndroSnitch SHA-256, not for all APT29 activity. Check for the value in the existing Poisoned Source group before adding a record. If the exact value is already present and active, don't add a duplicate unless a standalone record is needed for a distinct, approved reason.

1. Under **Threat intelligence → Intel explorer → Indicators**, use **New → Indicator → Pattern builder → File → SHA-256**. Paste the exact AndroSnitch value from the [Poisoned Source CSV](poisoned-source-iocs.csv).
2. Under **Kill chains**, select **Mitre → Collection** for this payload. In the description note the published source, and **Mobile ATT&CK TA0035 / T1533 (Data from Local System)** as the analyst mapping. This describes collection from the device, not the earlier campaign delivery. See [MITRE T1533](https://attack.mitre.org/techniques/T1533/).
3. Set your approved review window, leave **Revoked** unchecked, and don't select a relationship target unless there's a separate, supported object to link. Review the file-hash pattern and save. See [the form](../assets/defender/29_androsnitch-indicator-form.png) and [validity and relationship fields](../assets/defender/30_androsnitch-indicator-validity.png).
4. [The kill-chain draft](../assets/defender/31_androsnitch-kill-chain-draft.png) shows the controls, **not recommended values or the saved mapping**. The draft's LateralMovement and CommandAndControl entries should not be copied for this hash.
5. Reopen the saved object and check the hash and phase. In Advanced Hunting or Sentinel Logs, select the same workspace and a time range that contains the entry. Run this short intake check and expand the candidate row to compare the full hash:

```kusto
ThreatIntelIndicators
| top 10 by TimeGenerated desc
| project TimeGenerated, Pattern, ObservableValue, IsDeleted, Revoked
```

**What it does:** Displays the newest Sentinel indicator records and shows whether each was deleted or revoked.

**Verified lab result:** The expanded [Sentinel output](../assets/defender/32_sentinel-androsnitch-indicator-query.png) showed the exact SHA-256 and `IsDeleted = false`. This query does not show the saved phase and does not search device telemetry. A row verifies intelligence intake, not a block or detection. If no row appears, inspect the saved indicator and workspace before creating another entry.
