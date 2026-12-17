# Phishing awareness and email investigation with Microsoft Defender and Splunk

[TheHive-style CAT 0 report](incident-report.md) · [Screenshot gallery](screenshot-index.md)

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
2. Choose a date range around the receipt time. Set **Recipients → Equal any of** to your lab address and select **Refresh**. Narrow by subject or time if the search gives more than one match.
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

## Step 6: Proactive Threat Hunt

A proactive hunt starts with a question, not an alert. In this lab, use the harmless test as a known example to practice finding and cross-checking email evidence.

1. **State the hypothesis.** If Microsoft 365 processed the test message, Defender Explorer should show a record for the sender, recipient, and time. If the CSV containing that record was imported, Splunk should show the same message.
2. **Set the scope.** Start with the lab mailbox and the known test time. For a real investigation, use an approved search window and expand the scope only when the evidence supports it.
3. **Search and compare.** Use the Explorer filters and Splunk search from Steps 3–5. In a real case, start from the reported message and look for matching copies across authorized mailboxes. Confirm matches with the message ID when available; subject alone isn’t enough.
4. **Record the result and its limits.** Explorer showed **Delivered**, and Splunk found one manually imported record. Advanced Hunting returned no matching rows. A delivery record does not prove a click, and a one-row import cannot tell you whether other mailboxes received a message.

**Checkpoint:** You can say which source answered each question. If you used the sample CSV, you verified only the Splunk search.

## Step 7: Incident Response

Use this checklist to practice the decision you would make after a phishing report. Do not perform live containment in this lab.

1. **Triage and preserve evidence.** Record when the report came in, who received the message, the message ID if available, and its delivery status. Keep original evidence in the approved case system. Don’t open suspicious links or attachments.
2. **Determine the impact.** Verify who received the message and, if the relevant logs are available, look for user interaction or suspicious sign-ins. Record missing evidence as **unknown**, not as proof nothing happened.
3. **Escalate and contain if needed.** For a real incident, follow the playbook and coordinate with the authorized response team. The next action depends on the evidence: a confirmed malicious message may need removal; suspected account compromise may need account containment.
4. **Document the decision.** This lab used a training preview and a separate harmless delivery test. No live campaign was launched, no compromise was confirmed, and no containment or recovery was performed. See the [TheHive-style CAT 0 report](incident-report.md).

**Checkpoint:** The case notes explain what was confirmed, what remains unknown, and why the lab did not require containment.

## Step 8: Write and close the handoff

- **Classification:** CAT 0, Training and Exercise. No malicious incident confirmed.
- **Verified:** Outlook and Defender Explorer confirmed delivery of the plain-text control on December 16, 2026 at 5:34 p.m. HST (December 17 at 03:34 UTC). A manual CSV import produced one matching Splunk record.
- **Not verified:** Advanced Hunting visibility, click tracking, or a live Defender-to-Splunk feed. No campaign was launched. If you used the sample, report only that Splunk found the synthetic record; you didn’t independently verify email delivery.
- **Before sharing:** Remove real addresses, account names, tenant and message IDs, internal URLs, and tracking links from screenshots and exports. Use the redacted figures or the sample CSV in public work.
