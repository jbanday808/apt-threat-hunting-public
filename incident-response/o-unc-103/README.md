# Seven-Step Incident Response Process

**Author:** James Banday

[Proactive Threat Hunt](../../threat-hunt/o-unc-103/README.md) · [Preventive mitigations](mitigations/README.md) · [Incident response actions](incident-response.md) · [TheHive-style report](incident-report.md)

**When to use:** If the hunt confirms unauthorized activity, activate the authorized incident response process. For a credible suspected incident, escalate without waiting for complete attribution.

**What is incident response?** Incident response is a step-by-step process used to investigate and address a security incident. For example, a verified compromised computer may be isolated with approval and restored from clean evidence-backed backups. A recommendation is not a completed response action.

## Before you begin

- Confirm the authorized SOC/CSIRT lead, case owner and affected service owners.
- Open an approved case, preserve existing evidence and record UTC times.
- Use Entra ID, Defender Advanced Hunting and the connected Sentinel workspace for read-only analysis. Only authorized administrators may make containment or recovery changes.

This is a response workflow, not a record of actions performed in the O-UNC-103 practice hunt.

## Step 1 – Preparation

Build policies, playbooks, contact trees, logging pipelines, and immutable backups before an incident hits.

**In plain language:** Prepare people, procedures and reliable recovery resources before an attack.

**Record and verify:** Response plan, contacts, working log sources and recovery plan.

## Step 2 – Detection and reporting

Spot suspicious telemetry (SIEM, EDR/XDR, identity alerts), open a case, preserve volatile evidence, and notify key stakeholders.

**In plain language:** Recognize suspicious activity, record the evidence and alert the right people.

**Record and verify:** Case ID, UTC alert time, affected identity/system and evidence location.

## Step 3 – Triage and analysis

Validate severity, scope affected hosts/identities, reconstruct initial access and lateral movement, and flag legal/reporting triggers.

**In plain language:** Determine what happened, how serious it is, which systems are affected and which notifications are required.

**Record and verify:** Timeline, affected assets, known facts, uncertainties and escalation decision.

## Step 4 – Containment

Stop the spread with short-term isolation (hosts, tokens, sessions) and longer-term segmentation while keeping chain-of-custody records.

**In plain language:** Stop the threat from spreading while protecting evidence and minimizing service disruption.

**Record and verify:** Owner-approved action, time, affected scope and whether unauthorized activity stopped.

## Step 5 – Eradication and remediation

Remove malware, web shells, and persistence; patch root vulnerabilities; revoke excess privileges; and rotate credentials.

**In plain language:** Remove malicious access and fix the weakness that allowed the incident.

**Record and verify:** Removed access or persistence, corrected weakness and verification evidence.

## Step 6 – Recovery and validation

Restore from clean backups or rebuild affected assets, verify integrity, and monitor closely as production returns to normal.

**In plain language:** Safely restore services and verify normal operation without signs of the threat returning.

**Record and verify:** Service owner acceptance, validation results and monitoring plan.

## Step 7 – Post-incident lessons learned

Run a blameless review, document the timeline and root cause, and update detections, runbooks, and reporting workflows.

**In plain language:** Learn from the incident, improve defenses and track follow-up actions.

**Record and verify:** Lessons learned, detection changes, owners and due dates.

## Tools and KQL for each response stage

See the [tool and query mapping](incident-response.md#if-the-hypothesis-is-true) and [fine-tuned response KQL templates](queries/README.md). The original [hunt queries](../../detection-engineering/o-unc-103/queries/README.md) are separate.

## Handoff checklist

- [ ] Case ID, UTC time range and affected identities or services
- [ ] Evidence and scope; confirmed facts separated from potential findings
- [ ] Severity and notifications according to organizational policy
- [ ] Response actions, authorization and verification results
- [ ] Outstanding risks, monitoring plan, owners and due dates

## Hypothesis decision

![True, false and inconclusive response paths](../../threat-hunt/o-unc-103/diagrams/proactive-threat-hunt-decision.png)

- **True:** Activate incident response and follow the seven steps as appropriate. Preparation is ongoing, and containment can begin while analysis continues.
- **False / not supported within adequate coverage:** Document the search, retain validated intelligence and continue approved monitoring.
- **Inconclusive:** Request missing evidence, review unresolved findings and repeat the hunt; escalate credible risk.

Follow your organization’s authorized incident response procedures. The training walkthrough did not confirm compromise, so no production containment or remediation was performed.

**Reference:** [CISA federal incident and vulnerability response playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf), where applicable.
