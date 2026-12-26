# Seven-step incident response (if TRUE)

**What is incident response?** Incident response is a step-by-step process used to investigate and address a security incident. For example, a verified compromised computer may be isolated with approval and restored from clean evidence-backed backups. A recommendation is not a completed response action.

Use this process if corroborated evidence establishes unauthorized activity. No response was performed in the original hunt.

| Step | Action / what to look for | Tools | Recommendation |
|---|---|---|---|
| 1. Preparation | Confirm authority, contacts, time coverage and logging. | Entra, Sentinel, Defender, TheHive-style case, playbook | Verify relevant logs, access and backups. |
| 2. Detection and reporting | Validate alerts, IP matches and suspicious sign-ins. | Defender XDR, Sentinel, KQL, Entra, case system | Open case, preserve originals and timestamps; notify incident lead. |
| 3. Triage and analysis | Establish affected app IDs, owners, secret changes, mail and Azure activity. | Defender Advanced Hunting, Graph, AuditLogs, Azure Activity, Key Vault, MITRE | Confirm scope, severity and data impact. |
| 4. Containment | Stop continuing unauthorized access with owner approval. | Entra admin center, supported workload identity Conditional Access, Defender EDR | Restrict compromised app or user; monitor existing tokens; isolate endpoints only with evidence. |
| 5. Eradication and remediation | Remove unauthorized credentials and permissions, correct weaknesses. | Entra, Defender for Endpoint, Ivanti admin, change management | Rotate exposed credentials; apply relevant fixes; reimage only if integrity cannot be verified after evidence preservation. |
| 6. Recovery and validation | Check legitimate sign-ins, resource access and service health. | Defender, Sentinel, Entra, KQL, service owner | Reconnect integrations only with approval; monitor recurrence. |
| 7. Lessons learned | Record timeline, root cause if established, coverage and follow-ups. | Case system, Sentinel analytics, MITRE, playbook | Test and tune detections, resolve gaps and assign owners. |

Relevant read-only queries: [coverage](../../detection-engineering/storm-3429/queries/Q01A.kql), [IOC comparison](../../detection-engineering/storm-3429/queries/Q05A.kql), [application changes](../../detection-engineering/storm-3429/queries/Q08D.kql), [directory requests](../../detection-engineering/storm-3429/queries/Q09.kql), [mailbox activity](../../detection-engineering/storm-3429/queries/Q10.kql), [token correlation](../../detection-engineering/storm-3429/queries/Q11A.kql). Re-run before and after approved response actions using fixed time windows; queries do not contain or remediate threats.

[Incident report](incident-report.md) · [Mitigations](mitigations/README.md)
