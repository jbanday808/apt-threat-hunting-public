# Hunt validation and handoff checklist

Use this worksheet before interpreting results or reporting ATT&CK coverage. It applies to the [Sentinel and Splunk workflow](../setup-guide.md) and the [Defender workflow](defender-advanced-hunting.md). **Copy into the approved case system. Never commit filled-in production records to this public repo.** Start with [scope](#1-define-the-question-and-scope), then [validate the evidence](#2-validate-before-interpreting-a-result), and finish with the [5 Ws and handoff note](#4-conducting-a-good-turnover).

**What is validation?** Validation means checking that a result is accurate and supported by the original evidence. For example, an analyst may compare a matching Splunk sign-in with its original identity record. A handoff should state the verified fact, limitation and next action.

## 1. Define the question and scope

| Item | Record |
| --- | --- |
| Hypothesis and business risk | A specific behavior to test and the sensitive service, identity or asset at risk |
| Campaign and source | Publisher, observation and publication dates, exact link, confidence, and which campaign the indicator applies to |
| Authorized scope | UTC start and end, organizations, sources, mailbox/device groups, exclusions, collection limitations |
| Reproducibility | Query filename and Git commit, actual time and parameter choices, workspace type, query result limits or warnings |
| Decision owner | Assigned hunt lead, source owners, incident lead and next review time |

## 2. Validate before interpreting a result

1. **Check the fixture.** The [synthetic correlation test](../lab/README.md) should return only S-021 with A-087. Check the control examples: the different tenant, the registration before sign-in and the out-of-window registration are excluded. This validates the intended matching logic on sample records only.
2. **Check coverage.** Use [query 00](../../../detection-engineering/APT29/queries/00-coverage.kql) or the equivalent native source check. Confirm a known record passed from each required source to the query platform. Record available dates, late arrivals, excluded devices, sensor gaps, missing fields, table permissions and retention. A missing group or day in an aggregation is not a zero.
3. **Check a legitimate lookalike.** For example, verify that an approved enrollment, routine app credential rotation, or shared network address is explained by an owner or change record. Do not assume the query filters benign activity out for you.
4. **Check a positive control using approved synthetic or sanitized records.** Use the expected tenant, identity and time relationship; verify the query preserved the original event IDs. Do not reproduce the attack to test this guide.
5. **Record validation honestly.** Distinguish documentation review, a synthetic test, a controlled event imported by hand, and a live-source check. The [handset lab](../beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it) verified one event and an exact-match test. It did not verify continuous collection or campaign-window visibility. This repository makes no claim that production searches ran.

## 3. Triage, record and hand off

| Disposition | Minimum evidence to record |
| --- | --- |
| Lead | Matching behavior or indicator, original record IDs, business context, competing explanations, and the next corroboration check |
| Explained | Approved owner or workflow, supporting ticket or event, and why benign activity fits the evidence |
| Corroborated unauthorized activity | Native evidence and the approved escalation/containment owner. Record what each relevant [ATT&CK mapping](mitre-attack-mapping.md) actually supports; attribution is a separate question |
| No matches in scope | Sources, UTC range, retained coverage and verified controls, without claiming the environment is clear |
| Inconclusive | Missing or inconsistent evidence, which claim it prevents, responsible owner and next checkpoint |

**Shift handoff:** Report what happened, when it was last verified, who/what is in scope, what remains uncertain, and the approved next action. Keep raw exports and hashes in the approved evidence store. Follow the [incident response playbook](../../../incident-response/APT29/incident-response-and-mitigation.md) for case handling or use the [report template](../../../templates/incident-report.md) for the written record.

## 4. Conducting a good turnover

A good turnover lets the next threat hunt analyst resume from the last verified checkpoint, understand what the evidence supports, and know when to escalate. Use the approved case system as the source of truth. For active or high-priority leads, brief the incoming analyst directly and record who accepted the handoff.

### The 5 Ws of threat hunt turnover

Use the 5 Ws to open your handoff, then state the first action the incoming analyst should take. Separate verified facts from public reporting and identify what is still unknown.

| W | What to hand off | APT29 example |
| --- | --- | --- |
| **Who** | Who performed the work, who owns the next step, and who or what was affected. Keep actor attribution separate from local findings. | The Cyber Threat Hunter completed the public review. Mobile/Endpoint Security is the proposed lead for internal validation. No local affected user or device has been established. |
| **What** | What was reviewed, what was found, what was done, and the current disposition. | The maintainer reported adding all **18 published Poisoned Source indicators** to Sentinel threat intelligence. No internal logs were searched for the report, and no local result was established. |
| **When** | Distinguish activity dates, reporting dates, the actual search window, and the next checkpoint. Use UTC for handoff timestamps. | Sekoia observed activity in mid-October and published on November 4, 2026. The public review finished December 6, 2026 (UTC). The local search window and checkpoint remain to be set. |
| **Where** | Which sources and device groups were checked, which are missing, and where authorized evidence is stored. | The review used public reports. The reported indicator intake occurred in Sentinel through Defender’s Intel explorer. Internal mobile and network coverage is unverified. |
| **Why** | The hypothesis, the risk it addresses, and why the next check matters. Do not imply a root cause without evidence. | Check whether monitored mobile devices contacted campaign-related destinations. A match would justify follow-up, but it would not by itself prove compromise or data loss. |

### Outgoing analyst checklist

1. **Lead with status and risk.** Give the hunt reference, current disposition, business risk, affected scope if known, and the last verified time in UTC. Distinguish public intelligence, an unverified lead, corroborated unauthorized activity, no matches within verified coverage, and an inconclusive result.
2. **Show what actually ran.** Record the data sources and device groups searched, exact UTC window, query file and Git commit, parameters, and the last completed step. Note missing sources, limited retention, excluded assets, and late-arriving events. Mark planned checks separately from completed checks.
3. **Point to the evidence.** Link to saved queries, relevant native event IDs, and the timeline in the approved case system. State the key finding, its confidence, and any benign explanation ruled in or out. Keep raw logs, credentials, identifiers, and production exports out of this public repo.
4. **State what still needs a decision.** Record actions already taken, who approved them, what was verified, and any open approvals. Distinguish indicator intake from a hunt match, an alert, or a block. For ongoing harm, follow the incident escalation process immediately rather than waiting for shift change.
5. **Give the next analyst a starting point.** List the next check first. Assign each open item an owner, an agreed UTC checkpoint, and a clear completion test. State what evidence should trigger escalation and who receives it.
6. **Confirm acceptance.** Have the incoming analyst verify access to the case and evidence, repeat back the first action and escalation trigger, and record acceptance with a UTC timestamp. If there is no receiver or access is blocked, notify the duty lead and record who retains ownership.

### Copy-ready turnover note

Copy this into the approved case system and fill in the brackets. Leave open items marked as pending.

```text
Hunt reference / disposition:
Outgoing analyst / incoming analyst / handoff time (UTC):
Who / What / When / Where / Why (short summary):
Last verified checkpoint (UTC) / operational risk:
Authorized scope, exact UTC window, and coverage gaps:
Queries run (file, commit, parameters) / results and evidence links:
What the evidence supports / what remains unverified:
Actions taken / approvals and verification still pending:
First next action / assigned owner / due UTC / completion test:
Escalate to / trigger:
Incoming analyst acceptance / time (UTC):
```

### APT29 example: public-source review to internal validation

> **Status:** The December 6, 2026 public-source review is complete. Internal validation is pending. The maintainer reported adding all 18 Poisoned Source indicators to Sentinel threat intelligence. No internal logs were reviewed for the report, so local exposure and impact remain unassessed.
>
> **First action:** Mobile/Endpoint Security and Network Security should verify whether retained logs cover the mid-October campaign window and which devices were visible. Record the exact UTC window and gaps before running the [read-only Defender search](../../../detection-engineering/APT29/queries/10-poisoned-source-mobile-ioc-matches-mde.kql). If the records do not cover the relevant dates, record the coverage gap rather than reporting “no matches.”
>
> **Escalation:** If a credible indicator match appears, confirm the device and time in native records, then ask Identity or Endpoint Security to corroborate the activity. Escalate corroborated unauthorized activity to the incident lead. Assign the receiving analyst and a UTC checkpoint in the case system.

See the [public-source hunt report](../public-threat-hunt-2026-12-06.md#thehive-style-ir-summary) and the [incident report template](../../../templates/incident-report.md) for the written record.
