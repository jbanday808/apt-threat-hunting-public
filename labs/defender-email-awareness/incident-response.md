# Incident response and mitigation: suspected phishing email

[Back to the proactive hunt](proactive-threat-hunt.md) · [Incident report](incident-report.md) · [MITRE ATT&CK mapping](mitre-attack.md)

This workflow is for a **future corroborated phishing alert**. It uses seven practical handling steps, informed by [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). The current lab was **CAT 0: Training and Exercises**. No live campaign was launched, no compromise was confirmed, and no containment or recovery was required.

## 1. Preparation

Define the mailboxes and dates in scope. Confirm who can approve response actions and where to preserve evidence privately. Verify which email, sign-in, and endpoint records are available and how long each source retains them. Use UTC in the case timeline.

## 2. Detection

Start with the original reported message or Defender alert. Record the alert ID if available, sender, recipient, time, and message ID. Confirm in Defender Explorer or message trace whether the message was delivered, blocked, or otherwise handled. Do not open the link or attachment.

## 3. Analysis

Find matching messages in authorized mailboxes using message identifiers and corroborating metadata, not the subject alone. Separate **delivery**, **user interaction**, and **account or device impact**. If appropriate telemetry is available, compare email events with sign-in and endpoint records. If interaction cannot be verified, write **“Delivery confirmed; user interaction unknown.”**

## 4. Containment

**Not performed in this lab.** For a confirmed malicious message or signs of active compromise, escalate to the incident lead. Coordinate targeted actions under the approved playbook, such as quarantining matching messages or containing an affected account. Preserve evidence and record the approver, time, impact, and next check.

## 5. Eradication

**Not performed in this lab.** Remove verified malicious messages or artifacts and address any confirmed changes, such as unauthorized mailbox rules. Revoke sessions or reset credentials when the evidence and response policy warrant it. Verify that the corrective action addressed the findings.

## 6. Recovery

**Not applicable in this lab.** For an affected account or device, verify normal access, mail flow, and logging before returning it to service. Agree on a monitoring period, reopening criteria, and who signs off.

## 7. Post-incident activity

For this exercise, keep the delivery evidence, Splunk result, and documented coverage limits. For a real incident, record the timeline, impact, decisions, and root cause or remaining evidence gap. Give each follow-up action an owner, due date, and verification check.

## Proposed mitigation and verification

| Priority | Mitigation | Verification |
| --- | --- | --- |
| 1 | Practice the approved phishing reporting process. | Use a harmless fixture and confirm that the report reaches the response queue with enough details to investigate. |
| 2 | Verify mail visibility across Outlook, Defender Explorer, and Advanced Hunting. | Use a new plain-text control. Match the recipient and UTC time, and record any missing source separately from a delivery failure. |
| 3 | Validate live Splunk ingestion separately if needed. | Generate a new harmless control and verify a matching event arrives without a manual CSV upload. |
| 4 | Review least-privilege access and evidence handling. | Confirm a lab analyst can read the metadata needed for triage without unnecessary message-content access. |
