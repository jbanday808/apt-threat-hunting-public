# Seven-Step Incident Response Process

**Author:** James Banday

[Proactive Threat Hunt](../README.md) · [Preventive mitigations](../mitigations/README.md) · [Incident response actions](incident-response.md) · [TheHive-style report](incident-report.md)

**When to use:** If the hunt confirms unauthorized activity, activate the authorized incident response process. For a credible suspected incident, escalate without waiting for complete attribution.

## Step 1 – Preparation

Build policies, playbooks, contact trees, logging pipelines, and immutable backups before an incident hits.

**In plain language:** Prepare people, procedures and reliable recovery resources before an attack.

## Step 2 – Detection and reporting

Spot suspicious telemetry (SIEM, EDR/XDR, identity alerts), open a case, preserve volatile evidence, and notify key stakeholders.

**In plain language:** Recognize suspicious activity, record the evidence and alert the right people.

## Step 3 – Triage and analysis

Validate severity, scope affected hosts/identities, reconstruct initial access and lateral movement, and flag legal/reporting triggers.

**In plain language:** Determine what happened, how serious it is, which systems are affected and which notifications are required.

## Step 4 – Containment

Stop the spread with short-term isolation (hosts, tokens, sessions) and longer-term segmentation while keeping chain-of-custody records.

**In plain language:** Stop the threat from spreading while protecting evidence and minimizing service disruption.

## Step 5 – Eradication and remediation

Remove malware, web shells, and persistence; patch root vulnerabilities; revoke excess privileges; and rotate credentials.

**In plain language:** Remove malicious access and fix the weakness that allowed the incident.

## Step 6 – Recovery and validation

Restore from clean backups or rebuild affected assets, verify integrity, and monitor closely as production returns to normal.

**In plain language:** Safely restore services and verify normal operation without signs of the threat returning.

## Step 7 – Post-incident lessons learned

Run a blameless review, document the timeline and root cause, and update detections, runbooks, and reporting workflows.

**In plain language:** Learn from the incident, improve defenses and track follow-up actions.

## Tools and KQL for each response stage

See the [tool and query mapping](incident-response.md#if-the-hypothesis-is-true) and [fine-tuned response KQL templates](queries/README.md). The original [hunt queries](../queries/README.md) are separate.

## Hypothesis decision

![True, false and inconclusive response paths](../diagrams/proactive-threat-hunt-decision.png)

- **True:** Activate incident response and follow the seven steps as appropriate. Preparation is ongoing, and containment can begin while analysis continues.
- **False / not supported within adequate coverage:** Document the search, retain validated intelligence and continue approved monitoring.
- **Inconclusive:** Request missing evidence, review unresolved findings and repeat the hunt; escalate credible risk.

Follow your organization’s authorized incident response procedures. The training walkthrough did not confirm compromise, so no production containment or remediation was performed.

**Reference:** [CISA federal incident and vulnerability response playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf), where applicable.
