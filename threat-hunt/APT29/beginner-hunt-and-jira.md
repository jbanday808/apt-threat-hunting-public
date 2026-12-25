# Beginner threat hunt: from a question to a Jira handoff

**What you will finish:** One evidence-based decision, one clear handoff, and one detection or playbook improvement. The practice records below are fictional. They do not validate local APT29 activity, prove compromise, or represent a production SOC result.

**What is a threat hunt hypothesis?** A hypothesis is a specific question that can be tested against evidence. For example, an analyst may ask whether a known suspicious sign-in appeared in an approved account's records. Record whether the evidence supports the question, does not support it, or is inconclusive.

**What is Jira?** Jira is a tool for tracking work and decisions. For example, a SOC analyst can record an unresolved investigation lead, assign an owner and document the next check. A Jira ticket does not itself establish a confirmed incident.

## 1. Pick a route

- **No lab or accounts:** Use the [offline Zeek exercise](zeek/) for network evidence or the [offline SOC walkthrough](../../threat-hunt/soc-escalation/README.md) for identity and mailbox evidence. Write the case locally if Jira is unavailable.
- **New to SPL:** Start with the [step-by-step Splunk walkthrough](beginner-spl-walkthrough.md). Its first exercise runs without imported logs.
- **Splunk lab:** First confirm Splunk Web and a known event in [the lab setup guide](beginner-splunk-lab.md). Then run section 3 below.
- **Authorized logs:** Follow the [campaign workflow](README.md#run-in-this-order) and [telemetry guide](reference/telemetry-and-log-sources.md). Record the owner, approved scope, devices, UTC dates, and retention before searching. No production access is required for the practice path.

## 2. Choose one campaign and prove coverage

| Research route | Question | First evidence to look for |
| --- | --- | --- |
| Poisoned Source | Did a covered mobile device request or reach a reported domain? | Mobile DNS, proxy or secure web records. Verify off-network visibility for the device and app. |
| CaptiveCrunch | Did unexpected device-code sign-in or app activity lead to unauthorized access? | Authorized identity sign-ins and audit records, followed by endpoint or workload evidence. |
| Crop Up | What does the public sighting establish? | Public reporting only unless the cited material provides a separate, testable lead. |

Do not mix indicator lists. Search retained records only; don't visit, resolve, or probe any campaign indicator. For each source, find a known benign native event and confirm the SIEM copy, date, device, and required fields. If you have only Linux syslog or Windows endpoint events, record mobile DNS/web as **not assessed**, not **no matches**. See [the current public report](public-threat-hunt-2026-12-06.md) for what was actually reviewed.

## 3. Run three synthetic cases in Splunk

Open **Search & Reporting** and paste the search below. It generates temporary fictional rows in search results only. It doesn't ingest events, make network requests, or use real indicators.

~~~spl
| makeresults
| eval records=split("expected|14:00|dns|MOBILE-LAB-01|Lookup for update-check.example;expected|14:02|scan_record|MOBILE-LAB-01|Approved job matches device name destination and time;gap|14:00|alert|MOBILE-LAB-02|High severity: possible compromise;gap|14:04|dns|MOBILE-LAB-02|Lookup for update-check.example;gap|14:08|coverage|MOBILE-LAB-02|No proxy or endpoint evidence;escalate|14:00|dns|MOBILE-LAB-03|Lookup for review.example;escalate|14:01|proxy|MOBILE-LAB-03|Allowed request for review.example with device ID;escalate|14:02|endpoint|MOBILE-LAB-03|Policy-tagged unexpected process on same device",";")
| mvexpand records
| eval f=split(records,"|")
| eval case_id=mvindex(f,0), event_utc=mvindex(f,1), log_source=mvindex(f,2), device=mvindex(f,3), evidence=mvindex(f,4)
| sort 0 case_id event_utc
| table case_id event_utc log_source device evidence
~~~

**What it does:** Creates fictional hunt rows so you can practice reviewing expected activity, coverage gaps, and escalation without using live data.

**Expected output:** Eight rows across three case IDs. For each case, decide what the records support before reading the answers below.

| Case | Expected analyst decision | What changes the decision |
| --- | --- | --- |
| expected | Close as expected activity in this exercise. | The trusted job record matches device, destination and time. In real work, check the original approval before closing. |
| gap | Keep open and assign a second-source check. | A lookup was observed; a missing proxy or endpoint record neither confirms compromise nor makes it benign. |
| escalate | Escalate for priority human review. | Two additional sources support a higher-priority review. Verify process-to-connection linkage and impact before stating compromise or requesting containment. |

A DNS event does not prove a page visit. A proxy event does not prove execution or data loss. Matching timestamps do not identify the responsible process. Keep the original alert for review even if an analyst changes its severity.

## 4. Set up a Jira practice board

1. Go to [Atlassian Jira pricing](https://www.atlassian.com/software/jira/pricing) and choose **Free** for this solo exercise. A time-limited trial is optional and not needed. Use a personal lab site, keep access limited, and don't upload employer logs or restricted evidence. The same template works in a local Markdown file if you prefer no account.
2. In Jira, choose **Spaces → Create space** (some interfaces may say **Projects**), select **Kanban → Team-managed**, and name it **SOC Hunt Lab**. Use the board's default **To Do → In Progress → Done** flow. [Atlassian space setup](https://support.atlassian.com/jira-software-cloud/docs/create-a-new-project/).
3. Open three linked work items: **[LAB] Investigate unexpected DNS lookup**, **[LAB] Verify missing web visibility**, and **[LAB] Improve DNS alert review checklist**. Leave the investigation open until its required checks are done. Assign an owner and next update to every open item.
4. Start a real timer when you begin the simulated escalation review. Record when the alert reached you, when you first reviewed it, and when you acted. The first action can be a documented escalation, closure, or assigned evidence check. Use a **30-minute practice target**, not a claimed production service level. The sample event timestamps above are not your measured response times.

## 5. Copy this into your first Jira case

~~~text
Summary: [LAB] Unexpected DNS lookup with incomplete evidence
Data: Synthetic only
Owner / status: Lab analyst / Open
Alert received (UTC):
Review started (UTC):
First action (UTC):
Scope: MOBILE-LAB-02; sample rows in case_id=gap
Confirmed: One fictional DNS lookup was recorded.
Not verified: Connection, process, access, impact, and actor attribution.
Decision: Keep open. Assign a second-source check. The high-severity label is not evidence.
Next action: Verify proxy or endpoint coverage for the same device and time.
Next update (UTC):
Escalation trigger: A reliable additional source supports ongoing suspicious activity.
Related work: Coverage ticket and detection-improvement ticket.
Closure evidence: Pending.
~~~

**One-sentence stakeholder update:** “A device looked up a flagged name. We haven’t confirmed a connection or impact. The next check is to verify whether web logs cover that device.”

### Optional: hand off the verified Galaxy practice test

Use this for the [controlled handset lab](beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it), not for the fictional alert above or a real incident.

~~~text
Summary: [LAB] Verify a handset DNS record and an exact-hostname search
Practice status: Passed. One controlled phone event matched its manual Splunk copy.
Search result: Three practice rows. Only the fictional exact hostname matched.
Real hunt status: Local Poisoned Source exposure not assessed.
Gap: Retained mobile DNS or web records covering October 10 to November 4, 2026 UTC were not verified.
Next action: The authorized source owner confirms dates, device visibility, and a known-good event.
Closure: Close this practice ticket only. Keep campaign validation separate.
~~~

See the [worked handoff](../../templates/incident-report.md#december-12-follow-up-handset-dns-lab-validation) for evidence and limits.

## 6. Re-test and publish only sanitized results

1. Re-run the three cases against your revised decision checklist. Only the verified normal case should close. The coverage gap stays open. The corroborated case reaches the analyst. Record actual outcomes and any mismatch.
2. In a real SOC, automation may gather evidence and draft a handoff. Keep escalation and containment decisions with an authorized person. No live paging, blocking, account changes, or public lookups are needed for this exercise.
3. Share a sanitized case, coverage note, and three-row test matrix. Include the query revision, input scope, evidence limits, owner and next action. Keep private Jira links, tokens, DNS challenges, lab addresses, and raw logs out of public artifacts.
4. For a real authorized hunt, use **no matches in the reviewed records** only for verified coverage. Use **not assessed** or **inconclusive** for missing sources, and escalate corroborated unauthorized activity without waiting for attribution.

[Main setup guide](setup-guide.md) · [Validation and turnover checklist](reference/hunt-validation-checklist.md) · [Incident report template](../../templates/incident-report.md)
