# Preventive mitigations

**Author:** James Banday

[Proactive threat hunt](../../../threat-hunt/o-unc-103/README.md) · [MITRE ATT&CK mapping](../../../threat-hunt/o-unc-103/mitre-attack/README.md) · [Incident response actions](../incident-response.md)

**Goal:** Reduce the risk of compromised identities accessing Microsoft resources before an incident occurs.

**What are mitigations?** Mitigations are protective measures that reduce the likelihood or impact of a security incident. For example, an organization can review unnecessary access permissions or apply security updates. The effectiveness of a change needs to be verified.

## Before you begin

Confirm the tenant owner, affected accounts/applications, approval process and current security controls. Review configuration and evidence in read-only mode first. The owner must approve any production change.

## Step-by-step mitigations

| Step | Control | What to review or request | How to verify |
| --- | --- | --- | --- |
| 1 | Phishing-resistant MFA | Confirm privileged users must use strong authentication so a password alone is not enough. | Review authorized sign-in and Conditional Access records. |
| 2 | Conditional Access | Check that approved access requirements reflect account, device and organizational policy. | Review policy outcomes and any approved exceptions with the owner. |
| 3 | Least privilege | Review privileged users and application permissions; remove unnecessary access only through approval. | Compare assigned permissions with documented business requirements. |
| 4 | Secure application credentials | Ask the application owner to protect and rotate exposed credentials; use approved managed identities or certificates where suitable. | Confirm only authorized credentials remain and expected application activity continues. |
| 5 | Logging and alert review | Check sign-in, directory audit, Microsoft 365 and Graph coverage. | Run [sign-in verification](../../../detection-engineering/o-unc-103/queries/01_verify_sign_in_logs.kql), [OfficeActivity coverage](../../../detection-engineering/o-unc-103/queries/11_office_activity_coverage.kql) and [Graph coverage](../../../detection-engineering/o-unc-103/queries/13_graph_activity_coverage.kql); investigate missing data. |
| 6 | Regular proactive hunts | Continue reviewing new threat intelligence, unexplained activity and open alerts. | Record each hunt's scope, findings and next review date. |

## Record and follow up

For each proposed improvement, record the current condition, recommended control, owner, approval, completion date and verification evidence. If unauthorized activity is confirmed, escalate to the [incident response workflow](../README.md).

**Lab outcome:** No production mitigation changes were performed. Proposed controls require review with the authorized tenant owner. See [Microsoft's compromised application investigation guidance](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-compromised-malicious-app).
