# Phishing awareness and email investigation with Microsoft Defender and Splunk

[Proactive Threat Hunt](proactive-threat-hunt.md) · [Incident Response and Mitigation](../../incident-response/defender-email-awareness/incident-response.md) · [MITRE ATT&CK Mapping](mitre-attack.md)

**What is phishing awareness?** Phishing awareness is learning to recognize suspicious messages that attempt to trick people. For example, a deceptive email may ask someone to verify an account urgently. This lab used a harmless delivery test to validate email records, not a live phishing campaign.

**What is Microsoft Defender for Office 365?** It is a security service that helps protect email and collaboration tools from suspicious content. For example, an analyst can review the delivery status of a known harmless test email.

## Case overview

- **Goal:** Recognize a suspicious request and trace a separate harmless delivery record from Defender to Splunk.
- **Setup:** Authorized Microsoft 365 lab mailboxes, Defender Threat Explorer, and Splunk. Use the [sample CSV](samples/inbound-control.csv) if Defender is unavailable.
- **What you did:** [Start with Step 1](#step-1-recognize-and-report-a-suspicious-request), then follow the delivery, export, import, and search steps.
- **What you found:** The lab documents delivery and a manually imported record, not a real phishing incident. [Incident report](../../incident-response/defender-email-awareness/incident-report.md)
- **What you’d do differently:** Validate continuous forwarding separately. A successful manual import does not prove that future events will arrive automatically.

[TheHive-style CAT 0 report](../../incident-response/defender-email-awareness/incident-report.md) · [Screenshot gallery](screenshot-index.md) · [Troubleshooting](../../troubleshooting/threat-hunt/defender-email-awareness/troubleshooting.md)

**Goal:** Recognize a suspicious request, verify delivery of a separate harmless test email, and find the same record in Splunk. This is a defensive lab, not a live phishing campaign. Allow about 20 minutes if you already have access.

**Before you start:** Use a Microsoft 365 lab mailbox you control, a second mailbox you control, read access to Defender Threat Explorer, and permission to upload a file to a Splunk lab index. No links, attachments, or credentials are needed in the test message. **No Defender access?** Complete Step 1, download the [sample CSV](samples/inbound-control.csv) using GitHub’s download button, then skip to Step 4.

## Tools and software

| Tool | What it does | Role in this guide |
|---|---|---|
| Microsoft Defender for Office 365 | Helps protect email and record security activity. | Reviewed a training preview and a separate harmless delivery test. |
| Microsoft 365 / Exchange | Manages cloud mailboxes and mail delivery. | Reviewed authorized lab mailbox delivery and trace results. |
| Splunk / SPL | Searches collected or imported security records. | Found the manually imported matching delivery record. |
| MITRE ATT&CK | Reference for attacker behaviors. | Distinguished awareness practice from a confirmed phishing incident. |

## Step 1: Recognize and report a suspicious request

Read this example on screen. **Do not send it.**

> An unexpected task notice asks you to sign in to review an assignment you don’t recognize.

Ask: Was I expecting this? Does the sender’s full address match the organization? Can I verify the assignment by opening the trusted app directly? For a real suspicious email, don’t click or reply. Use your organization’s approved **Report phishing** process.

**Checkpoint:** You can explain why a familiar display name does not prove who sent the email.

## What I did in Defender: Training preview

I used a built-in Microsoft Defender training template for a preview. I did not author a custom template or launch a campaign.

1. **Reviewed the training options.** In Microsoft Defender’s Attack Simulation Training area, I reviewed the built-in templates and prepared a preview for my own lab mailbox. [Figure 7](screenshot-index.md#figure-7)
2. **Checked that Defender sent the preview.** The portal confirmed the test message was sent. That confirmed the send, not receipt or user interaction. [Figure 11](screenshot-index.md#figure-11)
3. **Verified receipt in Outlook.** I found the preview in the lab inbox at **3:50 p.m. HST on December 16, 2026** (**01:50 UTC on December 17**). The public screenshot omits message content and sender details. [Figure 13](screenshot-index.md#figure-13)
4. **Recorded what the evidence did not show.** A separate URL reputation lookup was a screening signal. It did not confirm a click, credential submission, or compromise. [Figure 14](screenshot-index.md#figure-14)
5. **Ran a separate mail delivery test.** I used a plain-text control with no links or attachments to validate delivery in Defender and the subsequent CSV import into Splunk. That is the test in Steps 2–5 below, not the training preview.

### Worked example: Did the training preview reach the lab inbox?

1. **Use the built-in preview as the test.** In this run, I used a Microsoft Defender training template and sent a preview only to my own lab mailbox. I did not launch a campaign.
2. **Verify the send.** Defender displayed **Test email successfully sent**. That confirmed the preview was sent from the portal.

   ![Defender confirms the test preview was sent](screenshots/11_preview-confirmation.png)

3. **Verify receipt separately.** I opened the lab Outlook inbox and found the preview at **3:50 p.m. HST**. The screenshot preserves the receipt time and Outlook’s blocked-content banner. The message body and identifying details are omitted.

   ![Redacted Outlook screenshot showing the preview receipt time](screenshots/13_preview-received.png)

**Result: Pass for preview receipt only.** The send confirmation and inbox copy verify that the preview reached the lab mailbox. They do not verify click tracking, credential submission, or delivery to anyone else. The plain-text test in Step 2 is separate.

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

**What it does:** Finds the benign inbound test email in Defender and shows its recorded delivery action.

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

**What it does:** Finds the manually imported Defender test email in Splunk and displays the recorded delivery and direction.

**Checkpoint:** A single upload of the one-row CSV should return one **Delivered / Inbound** row. Compare its subject, recipient, and time with the Defender export. If nothing appears, search `index=m365_lab` alone and check the time range, index, host, and source type. Don’t re-upload until you know the row is missing. [Figure 49](screenshot-index.md#figure-49)

## Step 6: Write and close the handoff

- **Classification:** CAT 0, Training and Exercise. No malicious incident confirmed.
- **Verified:** Outlook and Defender Explorer confirmed delivery of the plain-text control on December 16, 2026 at 5:34 p.m. HST (December 17 at 03:34 UTC). A manual CSV import produced one matching Splunk record.
- **Not verified:** Advanced Hunting visibility, click tracking, or a live Defender-to-Splunk feed. No campaign was launched. If you used the sample, report only that Splunk found the synthetic record; you didn’t independently verify email delivery.
- **Before sharing:** Remove real addresses, account names, tenant and message IDs, internal URLs, and tracking links from screenshots and exports. Use the redacted figures or the sample CSV in public work.

## Troubleshooting: errors, fixes, and verification

See [Troubleshooting: Errors, Fixes, and Verification](../../troubleshooting/threat-hunt/defender-email-awareness/troubleshooting.md) for the six lab issues, how to check each fix, and the unresolved Advanced Hunting gap.
