# Senior SOC walkthrough: review, respond, hand off

**What is a SOC?** A Security Operations Center (SOC) is a team that monitors and investigates potential cybersecurity threats. For example, an analyst may investigate an unusual account sign-in and decide whether to escalate it. Escalation means asking the responsible team to review the evidence, not declaring compromise without validation.

## Case overview

- **Goal:** Decide whether a synthetic sign-in and mailbox-rule alert warrant human escalation.
- **Setup:** Offline example records; no SIEM required. Python is optional for the [read-only check](#read-only-automation).
- **What you did:** [Read the timeline](#scenario-and-decision), decide what to escalate, then compare your handoff with the example.
- **What you found:** The sample decision escalates the mailbox change without claiming compromise or data loss. [Sample handoff](#sample-case-record-and-handoff)
- **What you’d do differently:** Look for a shared session or request identifier and verify rule approval before attributing both events to one actor.

**Synthetic tabletop.** No employer data, live integration, or production incident result. This exercise is separate from the repository’s public APT29 research.

## Tools and resources

| Tool | What it does | Role in this guide |
|---|---|---|
| Synthetic case records | Practice evidence with known fictional details. | Reviewed the example sign-in and mailbox-rule alert. |
| Python (optional) | Runs read-only data analysis scripts. | Supports the optional local practice check. |
| Incident handoff format | Organizes findings and next decisions. | Documents the reason for escalation and unresolved questions. |

## Scenario and decision

An automated queue describes an unusual successful sign-in as low risk. A mailbox audit record shows a new forwarding rule for the same account three minutes later. The source records do not establish whether the same person or session created the rule. An unrelated DLP alert arrived nearby in time and is excluded from this account's timeline.

**Decision:** Override the low-risk recommendation and escalate for priority human review. Attempted mailbox persistence or unauthorized access is plausible; neither account compromise nor data disclosure is confirmed. Ask the identity and messaging owners to verify the sign-in, rule approval, and shared session or request evidence. If active unauthorized access is corroborated, the incident lead can request targeted session revocation or rule removal under the approved playbook. Preserve the original records first when practical; record the decision and verify the outcome after any approved action.

| UTC | Evidence | What it supports |
| --- | --- | --- |
| 14:02 | Identity event `id-01` | Successful sign-in for the account; not proof of who signed in. |
| 14:05 | Mail audit event `mail-02` | A forwarding rule was created; not proof that mail was forwarded. |
| 14:08 | Queue received the escalation | Start the review clock. |
| 14:20 | Analyst review started | 12 minutes to start review. The fixture does not measure time to action. |

## Prerequisites and evidence checks

- **Offline lab:** Python 3.9+ and the files in this folder. No dependencies, credentials, or external services.
- **For authorized operational use:** Confirm access, audit coverage, retention, timestamps and timezone, stable account identifiers, and source-to-SIEM delivery before drawing conclusions from missing events. Keep raw evidence in the approved case system.
- **Transfer to another stack:** Use the same evidence questions with Datadog Cloud SIEM, CrowdStrike Falcon, Okta, Google Workspace, email security, and AWS CloudTrail. Map fields and test visibility first. No vendor integrations or platform proficiency are claimed by this exercise.

## Read-only automation

From the repository root:

```bash
python3 threat-hunt/soc-escalation/triage.py threat-hunt/soc-escalation/fixture.json
python3 -m unittest discover -s threat-hunt/soc-escalation -v
```

**What it does:** Runs the triage exercise against the fictional alerts, then checks the results with the included tests.

The helper sorts normalized records, ignores unrelated subjects, labels visibility gaps, and measures time to start review. It never contacts services, changes a case, suppresses a notification, or authorizes containment. Matching the account is a reason to pivot, not proof of causation. The fixture intentionally leaves cloud coverage unavailable.

| Action | Boundary |
| --- | --- |
| Assemble a timeline and flag missing sources | Read-only on approved inputs. |
| Recommend escalation or draft a handoff | Analyst checks source records, edits the recommendation, and records the reason for any override. |
| Revoke sessions, disable accounts, isolate devices, delete rules, or change DLP policies | Requires approval and change authority. Verify effect and record rollback or restoration steps. |

## Sample case record and handoff

**LAB-001 · Open, priority review · Owner: SOC watch lead · Next update: 14:35 UTC.** Confirmed: recorded sign-in and rule creation for the same account. Unresolved: session linkage, authorized change, message delivery, and cloud coverage. Identity owner checks session linkage; messaging owner checks the rule and mail delivery audit. Preserve both evidence IDs and record who approves any action. Escalate immediately through the approved on-call channel if evidence shows ongoing unauthorized access.

**Executive update:** An unusual sign-in was followed by a mailbox rule change. We’re checking whether both actions were authorized. No unauthorized access or data loss has been confirmed. The next update is at 14:35 UTC.

## Improve the next investigation

- **Detection hypothesis:** Pair a reviewed anomalous sign-in with a new external forwarding rule for the same account within 15 minutes. Test sanctioned admin changes, unrelated events, and missing mail logs before tuning. Time proximity alone does not justify suppression or containment.
- **ATT&CK candidate:** [Email Forwarding Rule (T1114.003)](https://attack.mitre.org/techniques/T1114/003/). Use the mapping to describe the behavior being tested, not to infer attacker identity or claim collection occurred.
- **DLP and audit evidence:** Check whether the policy matched or blocked a transfer and whether a receiving system confirms delivery. Preserve the original alert, approval history and closure evidence in the authorized case system. Don’t lower a DLP policy based on one alert.
- **Measures:** Track time to first review and time to first action separately; record missing timestamps instead of counting them as success. Track automated verdict overrides by reason and recheck detection misses after tuning. Report alert counts alongside rates.

See the [incident report template](../../templates/incident-report.md) and [existing hunt turnover checklist](../../threat-hunt/APT29/reference/hunt-validation-checklist.md).
