# Proactive threat hunt: Microsoft Defender email awareness lab

[Back to the lab guide](README.md) · [Incident response and mitigation](../../incident-response/defender-email-awareness/incident-response.md) · [Incident report](../../incident-response/defender-email-awareness/incident-report.md) · [MITRE ATT&CK mapping](mitre-attack.md)

**Goal:** Practice looking for known activity without waiting for an alert. This is a controlled delivery check, not a search that confirmed a phishing incident. Use the separate plain-text test email, not the training preview.

**What is proactive threat hunting?** Proactive threat hunting means actively searching security records for possible threats instead of waiting for an alert. For example, an analyst can review unusual sign-ins to determine whether an account may have been accessed without permission. Findings must be supported by evidence.

**What is a threat hunt hypothesis?** A hypothesis is a specific question that can be tested against evidence. For example, an analyst may ask whether a known suspicious sign-in appeared in an approved account's records. Record whether the evidence supports the question, does not support it, or is inconclusive.

## Step 1: Start with a hypothesis

> If Microsoft 365 processed my test email, Defender Explorer should show a delivery record for the lab recipient and time. If I import that record into Splunk, I should find one matching row.

1. If you haven’t sent the control yet, follow [Step 2 of the lab guide](README.md#step-2-send-a-harmless-delivery-test). Use two mailboxes you control and send a plain-text email with no links or attachments.
2. Open the lab inbox and write down the exact subject, recipient, and receipt time with its time zone.

**Checkpoint:** You know what evidence would support the hypothesis. If you’re using the [sample CSV](samples/inbound-control.csv) instead, your question is only whether Splunk can find a known synthetic row. Go to Step 3B.

## Step 2: Define the search scope

1. Limit the first search to **one lab mailbox** and a short window around the receipt time.
2. Record the time in UTC. The lab control arrived on **December 17, 2026, at 03:34 UTC** (**December 16 at 5:34 p.m. HST**). A sample search window is **03:20–03:50 UTC** that day. Use your own test time if you are repeating the lab.
3. Note which sources you can check: Outlook for inbox receipt, Defender Explorer for delivery, Splunk for the imported CSV, and Advanced Hunting for an optional cross-check.

**Checkpoint:** You have a recipient, subject, start and end times, and a list of available sources.

## Step 3: Search and cross-check the records

### 3A. Find the delivery record in Defender Explorer

1. In Microsoft Defender, open **Email & collaboration → Explorer → All email**.
2. Set the date range to cover the receipt time. Choose **Recipients → Equal any of**, enter your lab mailbox, and select **Refresh**.
3. Find the test subject. If several messages appear, narrow by subject or time. Leave **Delivery action** unfiltered at first so blocked or junked results are not hidden.
4. Open the matching row. Compare the subject, recipient, and time to the inbox copy. Record the delivery action.

**Checkpoint:** The recorded lab result was **Delivered**. [Figure 47: Defender evidence](screenshot-index.md#figure-47)

### 3B. Import and find the record in Splunk

1. Export the matching email row from the Explorer results table, or download the sample CSV if you are taking the Splunk-only path. For a new import, follow the [upload instructions](README.md#step-4-upload-the-csv-to-splunk).
2. In **Search & Reporting**, set the time picker to **All time** for this isolated one-file check. Run the search below. Replace the index or host if you used different settings.

   ```spl
   index=m365_lab sourcetype=csv host=defender-explorer "Inbound Control Test"
   | rename "Delivery action" AS Delivery, Directionality AS Direction
   | table _time Subject Recipients Delivery Direction
   ```

   **What it does:** Finds the inbound-control message in the imported Splunk data and displays the recipient, delivery action, and direction.

3. Compare the subject, recipient, and time with the source CSV. If you imported a real lab export, compare them with the Defender record too. If nothing returns, check the time picker and try the lab index by itself before uploading again.

**Checkpoint:** One upload of the one-row file should return one **Delivered / Inbound** event. That verifies the imported record, not a live connection to Defender. [Figure 49: Splunk evidence](screenshot-index.md#figure-49)

**Using the sample CSV only?** Skip to [Step 4](#step-4-write-the-finding-and-its-limits).

### 3C. Check Advanced Hunting (optional)

1. Open **Hunting → Advanced hunting** in Microsoft Defender and use the [EmailEvents query](README.md#step-3-verify-and-export-the-record-in-defender).
2. Replace the sample address and set a window that covers your test. The guide’s last-24-hours filter is for a recent test. For an older test, use the recorded UTC window if it is still within retention.
3. Record whether the query found a row, returned zero, or could not run. Keep the query and time range with your notes.

**Checkpoint:** The recorded lab returned **zero matching rows**. Keep this separate from the Outlook and Explorer evidence. The cause was not established. See [Advanced Hunting troubleshooting](../../troubleshooting/threat-hunt/defender-email-awareness/troubleshooting.md#5-advanced-hunting-returned-zero-rows-even-though-the-message-arrived).

## Step 4: Write the finding and its limits

- **Verified in the recorded lab:** Outlook and Defender Explorer confirmed delivery. Splunk returned one matching record from a manual CSV upload.
- **Not verified:** Advanced Hunting visibility, delivery to other mailboxes, user interaction, or live Splunk ingestion. An empty query does not establish why the data is missing.
- **If you used the sample only:** Record **“Splunk found one synthetic record.”** Do not claim you independently verified email delivery.

For a future suspicious email, start with the reported message and look for matching copies in authorized mailboxes. Corroborate matches with the message ID, when available, and other original metadata. A matching subject alone is not enough.

## Step 5: Hand off or close

1. Record the hypothesis, UTC window, sources checked, matches, gaps, and next action.
2. Close the scoped **CAT 0: Training and Exercises** lab record. See the [incident report](../../incident-response/defender-email-awareness/incident-report.md).
3. If a future hunt finds corroborated suspicious activity, follow the [incident response workflow](../../incident-response/defender-email-awareness/incident-response.md) rather than using this lab’s disposition.

**Example handoff:** “Outlook and Defender Explorer confirmed test delivery. Splunk matched one manually imported event. Advanced Hunting returned no matching rows; cause unverified. No incident confirmed.”

**Example handoff (sample CSV only):** “Splunk returned one synthetic Delivered / Inbound row after a manual CSV upload. I didn’t test Outlook, Advanced Hunting, or live ingestion.”
