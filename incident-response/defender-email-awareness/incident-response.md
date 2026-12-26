# Incident response and mitigation: suspected phishing email

[Back to the proactive hunt](../../threat-hunt/defender-email-awareness/proactive-threat-hunt.md) · [Incident report](incident-report.md) · [MITRE ATT&CK mapping](../../threat-hunt/defender-email-awareness/mitre-attack.md)

This workflow is for a **future corroborated phishing alert**. It uses seven practical handling steps, informed by [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final). The current lab was **CAT 0: Training and Exercises**. No live campaign was launched, no compromise was confirmed, and no containment or recovery was required.

**What is incident response?** Incident response is a step-by-step process used to investigate and address a security incident. For example, a verified compromised computer may be isolated with approval and restored from clean evidence-backed backups. A recommendation is not a completed response action.

**What are mitigations?** Mitigations are protective measures that reduce the likelihood or impact of a security incident. For example, an organization can review unnecessary access permissions or apply security updates. The effectiveness of a change needs to be verified.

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

## DoD watch: Triage and de-escalate an authorized phishing exercise

This is a training example, not an official reporting form or instruction to contact a live watch. Use your component’s current SOP for the form, routing, reporting deadlines, and handling requirements. **JFHQ-DODIN** was the name used in the historical workflow; it was redesignated as [Cyber Defense Command (DCDC)](https://cyberdefensereview.army.mil/Portals/6/Documents/2025-vol10-iss3/CDR_V10_N3_A5_Warner.pdf#page=5). Use the current recipient and channel listed in your SOP.

1. **Open the alert and preserve the evidence.** Record the case ID, alert time in UTC, source, and observed activity. Use the original message, Defender records, and authorized logs to verify what was delivered and whether any follow-on activity was observed. Do not click the link or open the attachment.
2. **Verify authorization independently.** Contact the exercise lead through an approved channel. Compare the observed activity, timing, and recipients against the approved exercise plan. An email that claims to be part of an exercise is not proof. Keep unverified or out-of-scope activity under investigation and escalate it through the watch.
3. **Complete the required form.** After the watch lead approves the disposition, enter the local and upstream case IDs, exercise authorization reference, scoped findings, gaps, and approver. Record **CAT 0: Training and Exercises** if the evidence supports it and the current SOP uses that category. See the [CJCSM 6510.01B training reference](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52).
4. **Send the de-escalation notice through the approved channel.** If the SOP calls for email, route it through the designated watch to the approved JFHQ-DODIN/DCDC recipient. Include the completed form only if the SOP permits it. Log when the notice was sent and any acknowledgment or disposition required by the SOP. Do not assume a sent email closes the upstream case.

### Sample de-escalation email

**To:** [Approved watch recipient from the current reporting SOP]  
**Subject:** De-escalation request: CAT 0 authorized phishing exercise | [Case ID]

Hello,

Our watch reviewed [alert or case ID] at [UTC date and time]. The exercise lead confirmed the activity under [authorization reference], and the observed email matched the approved exercise window and recipient scope.

We request de-escalation to **CAT 0: Training and Exercises** for the verified in-scope activity. [Briefly state what the evidence confirmed, what remains unknown, and whether any out-of-scope activity is being tracked separately.] The watch lead approved the request at [UTC date and time].

[Attach the completed form or reference its approved location, per the SOP.] Please confirm the updated disposition if required.

[Watch role / component]

## Proposed mitigation and verification

| Priority | Mitigation | Verification |
| --- | --- | --- |
| 1 | Practice the approved phishing reporting process. | Use a harmless fixture and confirm that the report reaches the response queue with enough details to investigate. |
| 2 | Verify mail visibility across Outlook, Defender Explorer, and Advanced Hunting. | Use a new plain-text control. Match the recipient and UTC time, and record any missing source separately from a delivery failure. |
| 3 | Validate live Splunk ingestion separately if needed. | Generate a new harmless control and verify a matching event arrives without a manual CSV upload. |
| 4 | Review least-privilege access and evidence handling. | Confirm a lab analyst can read the metadata needed for triage without unnecessary message-content access. |
