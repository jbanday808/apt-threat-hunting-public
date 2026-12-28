# Troubleshooting: errors, fixes, and verification

[Back to the lab guide](../../../threat-hunt/defender-email-awareness/README.md) · [Screenshot gallery](../../../threat-hunt/defender-email-awareness/screenshot-index.md)

Start with the first tool that did not show the expected result. Work through one issue at a time and verify it before moving on. Use a lab mailbox and lab index. Have the authorized administrator handle any production license, DNS, or permission changes.

**What is troubleshooting?** Troubleshooting means identifying why a tool or search did not produce the expected result. For example, a search may return no records because the selected workspace or time range is wrong. Verify the fix without treating missing data as proof of safety.

## 1. Defender Plan 2 would not assign to the lab user

**Error:** Microsoft 365 said that assigning Defender for Office 365 Plan 2 required **Exchange Online (Plan 1)**.

1. In the **Microsoft 365 admin center**, go to **Users → Active users** and select the lab user.
2. Open **Licenses and apps**. Check whether the user has a license that provides the Exchange Online service plan named in the error.
3. If the required plan is already included, make sure it is enabled under **Apps**. If no available license provides it, ask your licensing admin instead of retrying or buying another license blindly.
4. Assign **Microsoft Defender for Office 365 (Plan 2)** to the same user and save. Reopen the user record and confirm both plans are enabled.

**Verify:** The error is gone and the Defender license is assigned to the intended lab user. This lab showed **1/1 assigned**. [Figure 6](../../../threat-hunt/defender-email-awareness/screenshot-index.md#figure-6) · [Microsoft licensing guide](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/assign-licenses-to-users)

## 2. Automatic domain setup showed an error

**Error:** The return page showed “Something went wrong” after the DNS-provider step.

1. Return to **Microsoft 365 admin center → Settings → Domains** and open your domain.
2. Check the ownership status. If it is already verified, skip to Issue 3. Don’t add a second verification record.
3. If verification is still pending, select the manual verification option and copy the **TXT name and value shown for your domain**.
4. Open the authoritative DNS provider’s records page. Check for an exact match. Add the verification TXT record only if it is missing, then save it.
5. Return to Microsoft 365 and select **Verify**. If the record is correct but not detected yet, allow time for DNS changes to propagate before retrying.

**Verify:** Microsoft 365 reports that you own the domain. Ownership verification is separate from mail routing. [Figure 34](../../../threat-hunt/defender-email-awareness/screenshot-index.md#figure-34) · [Microsoft domain setup guide](https://learn.microsoft.com/en-us/microsoft-365/admin/setup/add-domain)

## 3. Microsoft 365 did not detect DNS records, and the first inbound test bounced

**Error:** The setup wizard showed missing MX, Autodiscover CNAME, and SPF TXT records. The initial test to the old address did not reach the lab inbox.

1. Open **Exchange admin center → Recipients → Mailboxes**. Confirm the intended lab email address is assigned and the mailbox opens in Outlook. If you received a bounce, save it privately and check which address failed.
2. In the Microsoft 365 domain setup wizard, open **Add DNS records**. Use the values shown for your domain, not values copied from another lab.
3. At your DNS provider, compare the MX destination and priority, Autodiscover CNAME target, and SPF TXT value with Microsoft’s instructions. Correct only what is missing or wrong. If SPF already exists, keep one SPF record and include the mail services you actually authorize. Do not change production MX or replace custom routing without an approved cutover.
4. Save the changes and return to Microsoft 365. If the record is already correct, give it time to become visible before checking again.
5. Send a **new plain-text test** from a second mailbox you control to the updated lab address. Check Outlook, then use the [Defender filter in Step 3](../../../threat-hunt/defender-email-awareness/README.md#step-3-verify-and-export-the-record-in-defender).

**Verify:** Outlook shows the test and Defender Explorer marks it **Delivered**. This confirmed delivery to the updated address, not the cause of the original bounce. [Figure 47](../../../threat-hunt/defender-email-awareness/screenshot-index.md#figure-47) · [Microsoft DNS setup guide](https://learn.microsoft.com/en-us/microsoft-365/admin/get-help-with-domains/create-dns-records-at-any-dns-hosting-provider)

## 4. Exchange message trace showed “No data available”

**Error:** Clearing the subject filter alone did not return a result.

1. Send a fresh plain-text outbound test between two mailboxes you control. Note the exact sender, recipient, send time, and time zone.
2. In **Exchange admin center → Mail flow → Message trace**, select **Start a trace**.
3. Enter the sender and recipient. Pick a time range that covers the send time in the time zone displayed. Leave optional filters, including subject, blank on the first pass.
4. Select **Summary report → Search**. If the message was just sent, give the trace time to update. Recheck the addresses and time zone. If needed, remove the sender filter and rerun using the exact recipient and a short time window.
5. Open the matching message and read the event details. Check the destination inbox separately.

**Verify:** The lab returned one trace with **Received → Processed → Sent**. That shows Exchange sent the message onward; it does not by itself prove inbox receipt. [Figure 20](../../../threat-hunt/defender-email-awareness/screenshot-index.md#figure-20) · [Microsoft message trace guide](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac)

## 5. Advanced Hunting returned zero rows even though the message arrived

**Status: Unresolved.** Even the query generated from Explorer returned no matching `EmailEvents` rows. Creating a scoped metadata-reader role did not fix the gap or prove it was caused by permissions.

1. Confirm the message in Outlook and in Defender Explorer. Record the delivery time in UTC and the recipient privately.
2. Run the [Step 3 KQL query](../../../threat-hunt/defender-email-awareness/README.md#step-3-verify-and-export-the-record-in-defender). Replace the placeholder address. For an older test, use an explicit UTC window that includes the recorded delivery time, within the data retention for your tenant.
3. If there are no results, remove the subject filter first. A separate count can check whether the table returns any data in the time window at all. For a fresh test, use:

   ```kusto
   EmailEvents
   | where Timestamp >= ago(24h)
   | count
   ```

   **What it does:** Counts all Defender email records in the past 24 hours to distinguish an empty data source from a filter that found nothing.

4. If the table is unavailable or returns zero, ask the tenant admin to verify that Defender for Office 365 is deployed and that your assigned role includes authorized email metadata read access. Don’t grant broad or message-content access just to make this query work.
5. If the gap persists, preserve the Explorer result, UTC window, KQL, and result for the tenant admin or Microsoft support. Keep real identifiers and raw records private.

**Workaround:** Verify delivery in Explorer and use its CSV export for Splunk. This bypasses the missing hunting record; it does not fix Advanced Hunting. [Microsoft’s hunting permissions guide](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview) · [EmailEvents reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)

## 6. Splunk did not have the Defender record to search

**Issue:** The lab did not have a live Defender-to-Splunk feed. Changing the Splunk web address does not import logs.

1. In Defender Explorer, filter to the test message and select **Export** above the email results table, not **Export chart data**. Confirm the CSV contains a header and one matching data row. If you have no Defender access, use the [sample CSV](../../../threat-hunt/defender-email-awareness/samples/inbound-control.csv).
2. In Splunk, go to **Settings → Add Data → Upload**. Select the CSV. Set the source type to `csv` and check that the preview separates the columns and interprets the email timestamp correctly.
3. Set **Host** to the constant `defender-explorer`. Choose the approved lab index, `m365_lab` in this guide. Review the settings and submit once.
4. In **Search & Reporting**, choose **All time** for this one-file check and search `index=m365_lab` first. Substitute your actual lab index if different. Confirm the row’s host, source type, and timestamp before adding more filters.
5. Run the [Step 5 SPL](../../../threat-hunt/defender-email-awareness/README.md#step-5-find-the-record-with-spl). If the broad search finds the row but the filtered search does not, correct the filters or field names. If neither returns it, verify upload success and index access before considering another upload.

**Verify:** One upload should return one **Delivered / Inbound** event. The result proves the CSV import worked, not live ingestion. [Figure 49](../../../threat-hunt/defender-email-awareness/screenshot-index.md#figure-49)

[All troubleshooting guides](../../README.md)
