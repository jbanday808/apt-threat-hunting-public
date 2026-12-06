# Where to use the APT29 indicators in Microsoft Defender

The [CaptiveCrunch reference CSV](captivecrunch-iocs.csv) contains **17 published indicators: 7 domains, 8 IPv4 addresses, and 2 SHA-256 file hashes**. It is a defanged research list, not a Defender or Sentinel import template. This guide describes the portal paths; no tenant settings have been changed and no indicators have been uploaded.

For the **separate mobile hunt**, use the [Poisoned Source IOC pack](poisoned-source.md) and [query 10](../queries/10-poisoned-source-mobile-ioc-matches-mde.kql): 6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes. The numbered steps and batch counts below describe **CaptiveCrunch**; keep the mobile campaign in its own search or approved import batch.

## 1. Start in the right portal

If you have both Azure Home and Advanced Hunting open, switch to the **Advanced hunting** tab in the [Microsoft Defender portal](https://security.microsoft.com).

![Browser tabs showing Azure Home and Microsoft Defender Advanced Hunting](../assets/defender/azure-and-defender-tabs.png)

| What you want to do | Where to go | Effect |
| --- | --- | --- |
| Look for the 17 indicators in past events | **Investigation & response → Hunting → Advanced hunting** | Read-only search against retained logs. No upload or policy change. |
| Manage indicators for Defender for Endpoint | **Settings → Endpoints → Indicators**, under **Rules** | Creates or changes indicator policy for supported, in-scope devices. |
| Look up a campaign or manage Sentinel intelligence | **Threat intelligence → Intel explorer** | Searches intelligence and can manage Sentinel indicators when enabled and authorized. It does not by itself block anything in Defender for Endpoint. |

**Recommended first step:** Run the historical search. Then decide, with the security owner, which indicators are still appropriate for ongoing monitoring or a policy change. A public list is not a recommendation to block every entry.

## 2. Hunt for all 17 in retained logs

![Defender navigation showing Investigation & response, Hunting, and Advanced hunting](../assets/defender/advanced-hunting-navigation.png)

1. Open **Advanced hunting → New query** in Advanced mode. Confirm tenant, authorized devices and search window. Start with the [known-device visibility check](../defender-advanced-hunting.md#3-prove-visibility-before-looking-for-indicators).
2. Open [Defender query 09](../queries/09-captivecrunch-ioc-matches-mde.kql). Run **Block 1** for seven domains and eight IP addresses against network records. In a separate tab, run **Block 2** for two hashes against file records. The query includes the values already; there is nothing to import or visit.
3. Use **Run query**. For this read-only route, do not use **Create detection rule** or **Create summary rule**. Set the time picker to cover the query window where data is retained, rather than leaving it at **Last 7 days**.

![Advanced Hunting toolbar showing Run query and the time-range picker](../assets/defender/advanced-hunting-query-toolbar.png)

4. Open **Results**, not **Query history**. A shared or reassigned destination can generate a benign match, and a file hash match does not establish execution. Check the event action, process, timestamp and device. If SHA-256 isn’t populated, say that the file search did not cover those records.

![Advanced Hunting tabs showing Results, Query history, and Getting started](../assets/defender/advanced-hunting-results-tabs.png)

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

![Current Microsoft Defender menu showing Threat intelligence with Overview and Intel explorer](../assets/defender/threat-intelligence-navigation.png)

![Microsoft Defender Intel explorer with Indicators selected and the New and Import controls visible](../assets/defender/intel-explorer-indicators.png)

*This cropped Defender screenshot shows **Threat intelligence → Intel explorer → Indicators** and the **New** and **Import** controls. The browser details, indicator counts, and records are omitted. The Import menu is closed; this is not evidence of a completed import.*

- **Research an indicator:** In **Intel explorer**, use the search field inside Defender. A result from an intelligence source is not a match in your organization's telemetry. Use **Advanced hunting** for that check.
- **Add one Sentinel intelligence object, if authorized:** Open **Intel explorer → Indicators → New**. This workflow depends on the connected Sentinel workspace and permissions. Microsoft documents the [current Intel explorer navigation and creation workflow](https://learn.microsoft.com/en-us/defender-xdr/threat-intelligence-explorer#create-a-stix-object).
- **Bulk-import Sentinel intelligence, if authorized:** On the **Indicators** tab, open **Import**. If **Import using a file** is available, select it, confirm the authorized Sentinel workspace, and download the Sentinel file template. [Microsoft’s bulk-file instructions](https://learn.microsoft.com/en-us/azure/sentinel/indicators-bulk-file-import?tabs=defender-portal#select-an-import-template-for-your-threat-intelligence) also show a Sentinel menu path that may not appear in the newer Defender layout. If the Import control or file option is missing, check workspace onboarding, the Threat Intelligence solution, and permissions with the workspace owner; don't substitute **Watchlist** or the Defender Endpoint import page.
- **Set endpoint indicator policy:** Use **Settings → Endpoints → Indicators**, not **Overview** or **Intel explorer**. See [Microsoft's Endpoint indicator management guide](https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage).

The **Threat Intelligence Briefing Agent** card is separate from these workflows. Its availability is not a test of Advanced Hunting permissions or of whether you can manage indicators. The public screenshots do not show anyone’s tenant settings, query results, or a successful import.
