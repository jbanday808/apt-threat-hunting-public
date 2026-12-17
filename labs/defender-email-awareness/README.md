# Phishing awareness and email investigation with Microsoft Defender and Splunk

[Proactive Threat Hunt](proactive-threat-hunt.md) · [Incident Response and Mitigation](incident-response.md) · [MITRE ATT&CK Mapping](mitre-attack.md)

[TheHive-style CAT 0 report](incident-report.md) · [Screenshot gallery](screenshot-index.md) · [Troubleshooting](#troubleshooting-errors-fixes-and-verification)

**Goal:** Recognize a suspicious request, verify delivery of a separate harmless test email, and find the same record in Splunk. This is a defensive lab, not a live phishing campaign. Allow about 20 minutes if you already have access.

**Before you start:** Use a Microsoft 365 lab mailbox you control, a second mailbox you control, read access to Defender Threat Explorer, and permission to upload a file to a Splunk lab index. No links, attachments, or credentials are needed in the test message. **No Defender access?** Complete Step 1, download the [sample CSV](samples/inbound-control.csv) using GitHub’s download button, then skip to Step 4.

## Step 1: Recognize and report a suspicious request

Read this example on screen. **Do not send it.**

> An unexpected task notice asks you to sign in to review an assignment you don’t recognize.

Ask: Was I expecting this? Does the sender’s full address match the organization? Can I verify the assignment by opening the trusted app directly? For a real suspicious email, don’t click or reply. Use your organization’s approved **Report phishing** process.

**Checkpoint:** You can explain why a familiar display name does not prove who sent the email.

## Step 2: Send a harmless delivery test

1. From your second mailbox, start a new email addressed to your Microsoft 365 lab mailbox.
2. Set the subject to `Inbound Control Test - NET` and the body to `Testing inbound delivery.` Send it with no links or attachments.
3. Open the lab inbox, find the message, and note the sender, recipient, and receipt time with its time zone.

**Checkpoint:** The test appears in the lab inbox. If it bounces, check the exact recipient address and the mailbox’s inbound mail setup before continuing.

## Step 3: Verify and export the record in Defender

1. In the [Microsoft Defender portal](https://security.microsoft.com), open **Email & collaboration → Explorer → All email**.
2. Set the date range around the Outlook receipt time. Select **Recipients → Equal any of**, enter your lab mailbox address, then select **Refresh**. If more than one message appears, add a **Subject** filter using `Inbound Control Test` or narrow the time range. Search by recipient first; leave **Delivery action** unfiltered so you don’t hide blocked or junked results.
3. Find the test subject. Confirm that **Delivery action** is **Delivered**.
4. Select **Export** above the results table, not **Export chart data**. Open the CSV and verify that it has a header and one matching data row. Keep the original export private.

**Checkpoint:** Outlook shows the actual message and Defender shows its delivery record. [Figure 47](screenshot-index.md#figure-47) · [Microsoft’s Explorer guide](https://learn.microsoft.com/en-us/defender-office-365/threat-explorer-real-time-detections-about#all-email-view-in-threat-explorer)

**Optional KQL check:** Open **Hunting → Advanced hunting** and run the query below. Replace the sample address with your lab mailbox. For an older test, use the UTC range around its receipt time.

```kusto
EmailEvents
| where Timestamp >= ago(24h)
| where RecipientEmailAddress =~ "support@example.test"
| where Subject startswith "Inbound Control Test"
| project Timestamp, Subject, RecipientEmailAddress, DeliveryAction, EmailDirection
```

Advanced Hunting returned no rows for the control in this lab. That did not invalidate the inbox and Explorer evidence or explain the missing hunting data. Don’t increase permissions just to make the query return a result. [Microsoft’s EmailEvents reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)

## Step 4: Upload the CSV to Splunk

1. In Splunk, go to **Settings → Add Data → Upload**. Select your private export or the sample CSV and choose **Next**.
2. On **Set Source Type**, choose **csv**. Check the preview: one event should contain separate fields for the subject, recipient, and delivery action. The sample’s **Email date (UTC)** is **December 17, 2026 at 03:34 UTC**. Check that Splunk interprets it as UTC; the displayed time may use your Splunk time zone.
3. On **Input Settings**, set **Host** to the constant value `defender-explorer`. Choose the **Events** lab index `m365_lab`. If it doesn’t exist, use a permitted lab index and substitute its name in Step 5.
4. Select **Review**, verify the host, index, and source type, then **Submit** once.

**Checkpoint:** Splunk confirms the upload. This is a one-time file upload, not a live Defender feed.

## Step 5: Find the record with SPL

Open **Search & Reporting**. For the sample or an older export, use **All time** on your lab index, then run:

```spl
index=m365_lab sourcetype=csv host=defender-explorer "Inbound Control Test"
| rename "Delivery action" AS Delivery, Directionality AS Direction
| table _time Subject Recipients Delivery Direction
```

**Checkpoint:** A single upload of the one-row CSV should return one **Delivered / Inbound** row. Compare its subject, recipient, and time with the Defender export. If nothing appears, search `index=m365_lab` alone and check the time range, index, host, and source type. Don’t re-upload until you know the row is missing. [Figure 49](screenshot-index.md#figure-49)

## Step 6: Write and close the handoff

- **Classification:** CAT 0, Training and Exercise. No malicious incident confirmed.
- **Verified:** Outlook and Defender Explorer confirmed delivery of the plain-text control on December 16, 2026 at 5:34 p.m. HST (December 17 at 03:34 UTC). A manual CSV import produced one matching Splunk record.
- **Not verified:** Advanced Hunting visibility, click tracking, or a live Defender-to-Splunk feed. No campaign was launched. If you used the sample, report only that Splunk found the synthetic record; you didn’t independently verify email delivery.
- **Before sharing:** Remove real addresses, account names, tenant and message IDs, internal URLs, and tracking links from screenshots and exports. Use the redacted figures or the sample CSV in public work.

## Troubleshooting: errors, fixes, and verification

Start with the first tool that did not show the expected result. A missing row in one tool does not cancel evidence from another.

### 1. Defender Plan 2 would not assign to the lab user

**Error:** Microsoft 365 said the license also required **Exchange Online (Plan 1)**.  
**Fix:** In **Microsoft 365 admin center → Users → Active users**, select the lab user and open **Licenses and apps**. Check that the user has an active license that supplies the required Exchange Online service plan and that the plan is enabled. Then assign Defender for Office 365 Plan 2 and save.  
**Verify:** The Plan 2 license shows **1/1 assigned** in this lab. [Figure 6](screenshot-index.md#figure-6) · [Microsoft licensing guide](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/assign-licenses-to-users)

### 2. Automatic domain setup showed an error

**Error:** The return page showed “Something went wrong” after the DNS-provider step.  
**Fix:** Go back to **Microsoft 365 admin center → Settings → Domains** and check whether ownership was already verified. If it is still pending, check the exact ownership TXT record in your DNS provider and retry verification. In this lab, ownership was verified separately and mail records were added manually.  
**Verify:** Confirm Microsoft 365 shows the domain as verified before troubleshooting mail routing. [Figure 34](screenshot-index.md#figure-34)

### 3. Microsoft 365 did not detect DNS records, and the first inbound test bounced

**Error:** The setup wizard showed the MX, Autodiscover CNAME, and SPF TXT records as missing. An initial test to the old address did not reach the lab inbox.  
**Fix:** In your DNS provider, compare the mail records with the exact values Microsoft 365 displays for your domain. Verify that the existing mailbox has the intended address before changing mail routing. If a record is already correct, allow time for DNS changes to be detected; don’t add a duplicate SPF record. The lab used the updated mailbox address for a fresh plain-text test. Don’t replace production MX records without an approved change.  
**Verify:** The new message appeared in Outlook and Defender Explorer marked it **Delivered**. [Figure 47](screenshot-index.md#figure-47) · [Microsoft DNS setup guide](https://learn.microsoft.com/en-us/microsoft-365/admin/get-help-with-domains/create-dns-records-at-any-dns-hosting-provider)

### 4. Exchange message trace showed “No data available”

**Error:** Clearing the subject filter alone did not return a result.  
**Fix:** Send a fresh, harmless test from a mailbox you control. In **Exchange admin center → Mail flow → Message trace**, search using the exact sender and recipient, a time range that includes the send time, and the correct time zone. Leave the subject blank for the first pass and select **Summary report**.  
**Verify:** The lab’s fresh outbound test returned one trace result with **Received → Processed → Sent**. That showed Exchange sent the message onward; the destination inbox was checked separately. [Figure 20](screenshot-index.md#figure-20) · [Microsoft message trace guide](https://learn.microsoft.com/en-us/exchange/monitoring/trace-an-email-message/message-trace-modern-eac)

### 5. Advanced Hunting returned zero rows even though the message arrived

**Status: Unresolved.** The query generated from Explorer also returned zero matching `EmailEvents` rows. A scoped metadata-reader role was created, but that did not establish a permissions problem or fix the gap.  
**Next check:** Verify Defender for Office 365 deployment and the approved read permissions. Run the [Step 3 query](#step-3-verify-and-export-the-record-in-defender) with the mailbox and UTC time from Outlook. If it’s still empty, save the query, time range, and Explorer result for the tenant admin or Microsoft support.  
**Workaround:** Use Explorer to verify delivery and export a CSV. Report the hunting gap separately. [Microsoft’s EmailEvents reference](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)

### 6. Splunk did not have the Defender record to search

**Issue:** Changing the Splunk web address does not bring in Microsoft 365 logs. The lab did not have a live Defender-to-Splunk feed.  
**Fix:** Export the filtered **email results table** from Explorer, not chart data. Use **Add Data → Upload** and check the preview before submitting one time. Use a permitted lab index, the `csv` source type, and the host value used by your search.  
**Verify:** Run the [Step 5 SPL](#step-5-find-the-record-with-spl). If it returns nothing, search the lab index by itself and check the time picker, time zone, host, and source type before re-uploading. The lab recovered one **Delivered / Inbound** event through the manual import. [Figure 49](screenshot-index.md#figure-49)
