# Proactive threat hunt: Microsoft Defender email awareness lab

[Back to the lab guide](README.md) · [Incident response and mitigation](incident-response.md) · [Incident report](incident-report.md) · [MITRE ATT&CK mapping](mitre-attack.md)

## 1. Start with a hypothesis

If Microsoft 365 processed the harmless test email, Defender Explorer should show it for the known recipient and time. If the matching CSV row was imported, Splunk should show the same message.

## 2. Define the scope

Use one lab mailbox and a narrow time range around the test. Record which tools have data and whether the source is live or an imported file. For the recorded lab run, the control arrived at **03:34 UTC on December 17, 2026**.

## 3. Search and cross-check

1. In Defender Explorer, search for the test recipient and subject near the recorded time. Check the delivery action.
2. Use the [Splunk search in the lab guide](README.md#step-5-find-the-record-with-spl) to find the imported row. Compare the subject, recipient, and time with Explorer.
3. If available, try the [optional Advanced Hunting query](README.md#step-3-verify-and-export-the-record-in-defender). Record which data source and time range you searched, even if no results appear.

For a future suspicious email, start with the original reported message and look for matching copies in authorized mailboxes. Corroborate matches with a message identifier or other original metadata. A matching subject alone is not enough.

## 4. Report the finding and its limits

- **Verified:** Outlook and Defender Explorer confirmed delivery. Splunk returned one matching manually imported record. See [Defender evidence](screenshot-index.md#figure-47) and [Splunk evidence](screenshot-index.md#figure-49).
- **Not verified:** Advanced Hunting returned no matching rows for the control. That does not disprove delivery or explain the missing data. The CSV import does not establish live Splunk ingestion, delivery to other mailboxes, or user interaction.
- **Sample CSV path:** If you only used the sample, report that Splunk found a synthetic row. Do not claim you verified Microsoft 365 delivery.

## 5. Hand off or close

Record the search window, sources, finding, and coverage gaps. Close the scoped **CAT 0: Training and Exercises** case. If a future search finds corroborated suspicious activity, follow the [incident response workflow](incident-response.md) rather than carrying over the lab’s disposition.
