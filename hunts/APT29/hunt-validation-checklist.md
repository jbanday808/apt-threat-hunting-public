# Hunt validation and handoff checklist

Use this worksheet before interpreting results or reporting ATT&CK coverage. It applies to the [Sentinel and Splunk workflow](setup-guide.md) and the [Defender workflow](defender-advanced-hunting.md). **Copy into the approved case system. Never commit filled-in production records to this public repo.**

## 1. Define the question and scope

| Item | Record |
| --- | --- |
| Hypothesis and business risk | A specific behavior to test and the sensitive service, identity or asset at risk |
| Campaign and source | Publisher, observation and publication dates, exact link, confidence, and which campaign the indicator applies to |
| Authorized scope | UTC start and end, organizations, sources, mailbox/device groups, exclusions, collection limitations |
| Reproducibility | Query filename and Git commit, actual time and parameter choices, workspace type, query result limits or warnings |
| Decision owner | Assigned hunt lead, source owners, incident lead and next review time |

## 2. Validate before interpreting a result

1. **Check the fixture.** The [synthetic correlation test](lab/README.md) should return only S-021 with A-087. Check the control examples: the different tenant, the registration before sign-in and the out-of-window registration are excluded. This validates the intended matching logic on sample records only.
2. **Check coverage.** Use [query 00](queries/00-coverage.kql) or the equivalent native source check. Confirm a known record passed from each required source to the query platform. Record available dates, late arrivals, excluded devices, sensor gaps, missing fields, table permissions and retention. A missing group or day in an aggregation is not a zero.
3. **Check a legitimate lookalike.** For example, verify that an approved enrollment, routine app credential rotation, or shared network address is explained by an owner or change record. Do not assume the query filters benign activity out for you.
4. **Check a positive control using approved synthetic or sanitized records.** Use the expected tenant, identity and time relationship; verify the query preserved the original event IDs. Do not reproduce the attack to test this guide.
5. **Record validation honestly.** Distinguish source documentation checked, synthetic logic reviewed, a KQL fixture executed, and live validation. Only mark the step that actually happened. This repository makes no claim that production searches ran.

## 3. Triage, record and hand off

| Disposition | Minimum evidence to record |
| --- | --- |
| Lead | Matching behavior or indicator, original record IDs, business context, competing explanations, and the next corroboration check |
| Explained | Approved owner or workflow, supporting ticket or event, and why benign activity fits the evidence |
| Corroborated unauthorized activity | Native evidence and the approved escalation/containment owner. Record what each relevant [ATT&CK mapping](mitre-attack-mapping.md) actually supports; attribution is a separate question |
| No matches in scope | Sources, UTC range, retained coverage and verified controls, without claiming the environment is clear |
| Inconclusive | Missing or inconsistent evidence, which claim it prevents, responsible owner and next checkpoint |

**Shift handoff:** Report what happened, when it was last verified, who/what is in scope, what remains uncertain, and the approved next action. Keep raw exports and hashes in the approved evidence store. Follow the [incident response playbook](incident-response-and-mitigation.md) for case handling or use the [report template](../../templates/incident-report.md) for the written record.
