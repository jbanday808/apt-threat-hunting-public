# Troubleshooting: errors, fixes, and verification

[Back to the lab guide](README.md) · [Screenshot gallery](screenshot-index.md)


Start with the first tool that did not show the expected result. A missing row in one tool does not cancel evidence from another.

## 1. Defender Plan 2 would not assign to the lab user

**Error:** Microsoft 365 said the license also required **Exchange Online (Plan 1)**.  
**Fix:** In **Microsoft 365 admin center → Users → Active users**, select the lab user and open **Licenses and apps**. Check that the user has an active license that supplies the required Exchange Online service plan and that the plan is enabled. Then assign Defender for Office 365 Plan 2 and save.  
**Verify:** The Plan 2 license shows **1/1 assigned** in this lab. [Figure 6](screenshot-index.md#figure-6) · [Microsoft licensing guide](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/assign-licenses-to-users)

## 2. Automatic domain setup showed an error

**Error:** The return page showed “Something went wrong” after the DNS-provider step.  
**Fix:** Go back to **Microsoft 365 admin center → Settings → Domains** and check whether ownership was already verified. If it is still pending, check the exact ownership TXT record in your DNS provider and retry verification. In this lab, ownership was verified separately and mail records were added manually.  
**Verify:** Confirm Microsoft 365 shows the domain as verified before troubleshooting mail routing. [Figure 34](screenshot-index.md#figure-34)

## 3. Microsoft 365 did not detect DNS records, and the first inbound test bounced

**Error:** The setup wizard showed the MX, Autodiscover CNAME, and SPF TXT records as missing. An initial test to the old address did not reach the lab inbox.  
**Fix:** In your DNS provider, compare the mail records with the exact values Microsoft 365 displays for your domain. Verify that the existing mailbox has the intended address before changing mail routing. If a record is already correct, allow time for DNS changes to be detected; don’t add a duplicate SPF record. The lab used the updated mailbox address for a fresh plain-text test. Don’t replace production MX records without an approved change.  
**Verify:** The new message appeared in Outlook and Defender Explorer marked it **Delivered**. [Figure 47](screenshot-index.md#figure-47) · [Microsoft DNS setup guide](https://learn.microsoft.com/en-us/microsoft-365/admin/get-help-with-domains/create-dns-records-at-any-dns-hosting-provider)

## 4. Exchange message trace showed “No data available”

**Error:** Clearing the subject filter alone did not return a result.  
**Fix:** Send a fresh, harmless test from a mailbox you control. In **Exchange admin center → Mail flow → Message trace**, search using the exact sender and recipient, a time range that includes the send time, and the correct time zone. Leave the subject blank for the first pass and select **Summary report**.  
**Verify:** The lab’s fresh outbound test returned one trace result with **Received → Processed → Sent**. That showed Exchange sent the message onward; the destination inbox was checked separately. [Figure 20](screenshot-index.md#figure-20) · [Microsoft message trace guide](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac)

## 5. Advanced Hunting returned zero rows even though the message arrived

**Status: Unresolved.** The query generated from Explorer also returned zero matching `EmailEvents` rows. A scoped metadata-reader role was created, but that did not establish a permissions problem or fix the gap.  
**Next check:** Verify Defender for Office 365 deployment and the approved read permissions. Run the [Step 3 query](README.md#step-3-verify-and-export-the-record-in-defender) with the mailbox and UTC time from Outlook. If it’s still empty, save the query, time range, and Explorer result for the tenant admin or Microsoft support.  
**Workaround:** Use Explorer to verify delivery and export a CSV. Report the hunting gap separately. [Microsoft’s EmailEvents reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)

## 6. Splunk did not have the Defender record to search

**Issue:** Changing the Splunk web address does not bring in Microsoft 365 logs. The lab did not have a live Defender-to-Splunk feed.  
**Fix:** Export the filtered **email results table** from Explorer, not chart data. Use **Add Data → Upload** and check the preview before submitting one time. Use a permitted lab index, the `csv` source type, and the host value used by your search.  
**Verify:** Run the [Step 5 SPL](README.md#step-5-find-the-record-with-spl). If it returns nothing, search the lab index by itself and check the time picker, time zone, host, and source type before re-uploading. The lab recovered one **Delivered / Inbound** event through the manual import. [Figure 49](screenshot-index.md#figure-49)
