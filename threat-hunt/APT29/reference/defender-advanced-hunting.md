# Start the APT29 hunt in Microsoft Defender Advanced Hunting

**Start in Microsoft Defender, not Azure Home.** Pick the campaign, [confirm a known device is reporting](#3-prove-visibility-before-looking-for-indicators), then [run the matching query](#4-run-the-published-indicator-search). This guide does not create detections, change settings, isolate devices, or contact listed destinations.

![Browser tabs showing Azure Home and Microsoft Defender Advanced Hunting](../assets/defender/01_azure-and-defender-tabs.png)

**What is Defender Advanced Hunting?** It is a search tool in Microsoft Defender that helps analysts examine available security records. For example, an analyst can check whether a recorded program started or a sign-in appeared during a particular period. Missing records must be treated as a visibility limitation.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## 1. Choose the hunt and confirm access

This walkthrough starts with the **CaptiveCrunch endpoint checks**. The question is: “Did a device we monitor connect to published campaign infrastructure or record a matching file?” A match is a lead to investigate, not proof of APT29 activity.

The [December 2026 public-source report](../public-threat-hunt-2026-12-06.md) also discusses a **separate mobile campaign** and a newer public sighting without technical details. Query 09 does not test either of those. If you are validating the mobile investigation, first confirm your mobile device, network and identity coverage. Run [query 10](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql) against Defender telemetry you actually have, and use authorized mobile, DNS/proxy and identity records for gaps. A Windows endpoint search cannot clear unmonitored phones.

Before opening the editor:

1. Confirm the approved tenant, device groups, UTC time range, and where you'll keep case notes.
2. Confirm Microsoft Defender for Endpoint is supplying the required device records and your role can see the in-scope device group. Access to the portal alone does not establish that you can see every device or table.
3. Pick a known onboarded test device you are authorized to review. Use it to establish what normal visibility looks like.
4. Keep screenshots that show account names, tenant details, or Azure resources out of this public repo.

## 2. Open the Advanced Hunting editor

If you land on **Threat intelligence → Overview**, that page is for research. Select the **Advanced hunting** shortcut or follow step 2 below to query your logs. See the [current Threat intelligence screenshot and IOC paths](../iocs/defender-indicator-guide.md#4-find-the-right-place-from-threat-intelligence-overview).

1. Sign in to the [Microsoft Defender portal](https://security.microsoft.com) with your authorized work or school account. Confirm the selected organization.
2. Use **Investigation & response → Hunting → Advanced hunting**. If the menu is collapsed, expand it or search the navigation for **Advanced hunting**.
3. Open a new **query** tab and select **Advanced mode** if prompted to choose between guided and advanced modes. Do not select Hunting graph for these tabular searches.
4. Find the **Schema** pane or the editor’s table list. Check for `DeviceInfo`, `DeviceNetworkEvents`, and `DeviceFileEvents`. See [Microsoft’s mode guide](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-modes) and [access and limits](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview).
5. Paste one query at a time. Select **Run query**. Keep the UI time range wide enough to include the time filter in the query. An older investigation needs explicit UTC dates in a working copy and retained data; a wider picker alone won’t change an `ago()` filter. The repo queries default to 30 days. [Microsoft documents up to 90 days for supported data with an eligible ISOC license](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview); verify the oldest usable event for the specific source. A wider search window does not recover missing data.

**Where to click (cropped portal screenshots):**

![Defender navigation: Investigation & response, Hunting, Advanced hunting](../assets/defender/02_advanced-hunting-navigation.png)

![Advanced Hunting toolbar showing Run query, row limit and the time range picker](../assets/defender/03_advanced-hunting-query-toolbar.png)

The screenshot shows **Last 7 days**. Adjust the time range for the query you are running. For a read-only hunt, use **Run query**, not **Create detection rule** or **Create summary rule**.

**Checkpoint:** If Advanced Hunting is missing, or the tables cannot be found, confirm the signed-in account, tenant, permissions and service onboarding with an owner. Don’t change roles or connectors as part of this hunt.

## 3. Prove visibility before looking for indicators

Run this short device-inventory search:

```kusto
DeviceInfo
| where Timestamp >= ago(7d)
| summarize arg_max(Timestamp, DeviceName, OnboardingStatus) by DeviceId
| top 20 by Timestamp desc
| project Timestamp, DeviceName, DeviceId, OnboardingStatus
```

**What it does:** Shows the latest onboarding status for each recently seen Defender device, limited to 20 devices.

This lists the 20 most recently seen device records in the visible scope, with one latest record per device. If your known device isn't among the 20, insert a filter for its exact approved name immediately after the time filter, then rerun. An inventory row does not prove network and file telemetry are flowing.

Next, paste the following into a separate query tab. Replace the placeholder with the known device’s **Defender for Endpoint DeviceId**. This is not the Entra directory device object ID or the device name.

```kusto
let Target = "<approved-defender-device-id>";
DeviceNetworkEvents
| where Timestamp >= ago(7d) and DeviceId == Target
| summarize Events=count(), Latest=max(Timestamp)
```

**What it does:** Counts recent network events for the approved device and shows when the latest one was recorded.

**What to expect:** If the device had visible network activity, `Events` should be greater than zero and `Latest` should make sense for when the device was last used. Repeat separately with `DeviceFileEvents` in place of `DeviceNetworkEvents` to check file-record coverage. If a source comes back empty, record the gap. Check the exact DeviceId, device group, expected recent activity, sensor health, and time range before interpreting any later no-match. [Device inventory schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)

## 4. Run the published indicator search

To understand the separate locations for searching logs, adding endpoint indicators, or importing Sentinel intelligence, see [where to use the IOCs in Defender](../iocs/defender-indicator-guide.md).

Open [query 09 for CaptiveCrunch](../../../detection-engineering/APT29/queries/09-captivecrunch-ioc-matches-mde.kql) or [query 10 for Poisoned Source](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql). Both files have separate network and SHA-256 blocks, and each block defines its own lookback. Run them in **separate tabs** or paste one block at a time.

1. **Network block:** Copy the first block, beginning at the network label and ending at its first `order by Timestamp desc`. Run it. The results show the device, time, reported action, destination, initiating program and whether a domain or IP matched. Check the action and surrounding events before saying the connection succeeded. A destination match alone does not establish data transfer or compromise. [Network event schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
2. **File block:** Copy from the `Block 2` header through its `order by Timestamp desc`, stopping before the walkthrough comments. Run it independently. A match means the logged SHA-256 matched the published file fingerprint. Creation or another file event does not show that the file ran. SHA-256 is often missing in Defender file telemetry, so an empty results grid does not rule out matching files. You cannot compare a SHA-1 value directly to a SHA-256 indicator. [File event schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
3. Review the campaign-specific [CaptiveCrunch](../iocs/README.md) or [Poisoned Source](../iocs/poisoned-source.md) IOC pack for sources and date definitions. Do not visit or probe the destinations. A shared or reassigned IP can create a benign match. Use timing, device identity, and the related program to assess whether the activity fits the case.

**If the search is slow or limited:** start with a narrower interval or an approved known device, then expand deliberately. If the portal warns that results are limited, record that before making a scope claim. A short window helps triage but does not establish coverage of a longer campaign.

After running a query, select **Results** to review the returned rows. **Query history** shows prior runs; it is not the result grid.

![Advanced Hunting tabs: Results, Query history, and Getting started](../assets/defender/04_advanced-hunting-results-tabs.png)

These crops show navigation and controls only. They contain no account details, workspace names, query history entries, or result rows, and do not demonstrate a hunt outcome.

## 5. Investigate a single hit

1. From the result, capture `Timestamp` in UTC, `DeviceId`, `DeviceName`, `ReportId`, `ActionType`, and the matched value in the restricted case. For network and file records, keep **device name + timestamp + report ID** together rather than treating report ID as globally unique.
2. Open [query 07](../../../detection-engineering/APT29/queries/07-endpoint-network-mde.kql) in a separate tab. Use the hit’s Defender device ID. For a specific event, replace the broad time condition in a working copy with a bounded interval around the actual event (for example, 30 minutes either side), then expand if the evidence warrants it. Review the observed action, program, and related traffic.
3. If a file matched, check the device’s process timeline or authorized process records for the same device and time. Distinguish a recorded file creation from a recorded process launch. Use hashes or another stable reference when available; matching a file name alone can be misleading.
4. If evidence points to a user identity, pivot to the original Entra sign-in data and relevant workload auditing. The repo’s [user session pivot](../../../detection-engineering/APT29/queries/06-user-session-pivot.kql) expects Sentinel/Log Analytics tables. Use it in Defender only if the appropriate Sentinel workspace and tables are available there to your role. Otherwise use Azure Monitor Logs or the authorized native sources. A shared IP or nearby timestamp is not proof the records describe the same session. [Sentinel data in Defender Advanced Hunting](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender)
5. Check likely benign explanations with the device or system owner. If the evidence corroborates unauthorized access or execution, escalate under the [response playbook](../../../incident-response/APT29/incident-response-and-mitigation.md). Keep this hunt read-only and use approved incident procedures for any response action.

## 6. Document and close the hunt

Record the case scope, UTC range, named sources, query version, event references, observed result, alternate explanations and any blind spots. Save evidence only in the approved case system.

| Result | What to report |
| --- | --- |
| Match, still being checked | An indicator matched. Access, execution, or actor attribution is not established. Name the next check and its owner. |
| Matching activity independently corroborated | State the observed unauthorized behavior, affected scope, evidence and escalation. Keep attribution and disclosure separate. |
| No matches with verified coverage | “No matches in the records reviewed,” followed by the device group, interval and sources. |
| Missing coverage, time range, permission, or hash data | “Inconclusive for the uncovered scope.” Name the gap and owner. |

See the [completed public-source report](../public-threat-hunt-2026-12-06.md) for how to separate published findings from local evidence. **Do not copy its public intelligence disposition as if it were the outcome of a live hunt.**

## Troubleshooting checklist

- **Query won’t parse:** Confirm you're in Advanced mode; paste one complete query or one block of 09 or 10. Copy raw code, not Markdown fences or line numbers. In the repo’s KQL files, `//` comments are explanatory.
- **Table not available:** Check the tenant, device group permissions, the data-producing service, and whether the table belongs to a connected Sentinel workspace. Do not switch tenants to make the query run unless authorized.
- **No results:** Run the known-device test first, check UI and query filters, verify retention, and confirm the format of the device ID. Look at network and file coverage separately.
- **A hit lacks context:** Review its native row and correlated telemetry before labeling it compromised, benign, or attributable to a specific actor.
