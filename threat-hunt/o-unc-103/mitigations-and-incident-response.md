# Mitigations and incident response

[Hunt walkthrough](README.md) · [TheHive-style report](incident-report.md) · [ATT&CK mapping](mitre-attack/README.md) · [Seven-step incident response](incident-response/README.md)

## Preventive mitigations

| Control | Plain-language purpose |
| --- | --- |
| Phishing-resistant MFA for privileged users | Require strong verification so a password alone is not enough. |
| Conditional Access | Restrict access using approved identities, devices and appropriate conditions. |
| Least privilege | Give people and applications only the access required for legitimate duties. |
| Secure application credentials | Use owner-approved managed identities or certificates where suitable; rotate exposed secrets and keep credentials out of code. |
| Logging and alert review | Verify authentication, audit and resource logs are collected; investigate unexplained activity and alerts. |
| Regular threat hunts | Recheck new intelligence and review changing identity behavior. |

Make changes only through the authorized tenant owner and applicable change process. [Microsoft compromised application investigation guidance](https://learn.microsoft.com/en-us/security/zero-trust/security-operations-playbook-compromised-malicious-app).

## If the hypothesis is TRUE

**Meaning:** Verified evidence confirms unauthorized access or another security incident, not merely a suspicious login.

1. **Preparation:** Prepare policies, playbooks, evidence collection, contact procedures and recovery resources.
2. **Detection and reporting:** Identify suspicious activity, open a case, preserve evidence and notify stakeholders.
3. **Triage and analysis:** Validate scope, severity, initial access, lateral movement and reporting requirements.
4. **Containment:** Stop continuing unauthorized access while preserving evidence and limiting disruption.
5. **Eradication and remediation:** Remove persistence, correct weaknesses, revoke excess privileges and rotate compromised credentials.
6. **Recovery and validation:** Restore approved services, verify integrity and monitor for recurrence.
7. **Post-incident lessons learned:** Document the timeline, root cause and improvements; track follow-up actions.

See the [dedicated seven-step incident response guide](incident-response/README.md) for the full process and plain-language explanations.

Escalate through the approved SOC/CSIRT and incident reporting process. Do not take production action without authorization. See [CISA's federal incident response playbook](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf), where applicable.

## If the hypothesis is FALSE / not supported

**Meaning:** No supporting evidence was found within adequate, verified coverage, or observed activity was explained as authorized.

1. Document what was actually reviewed and any legitimate explanation.
2. Record the search results, confidence and coverage.
3. Retain validated intelligence and adjust approved monitoring when appropriate.
4. Close the scoped hunt and schedule a future review.

No evidence in the reviewed records does not mean the whole organization is free from compromise.

## If the result is INCONCLUSIVE

1. Document missing data or unresolved evidence.
2. Request the required logs from the authorized owner; review open alerts and unexplained sessions.
3. Escalate credible risk promptly.
4. Repeat the hunt and update the report.

**Actual lab outcome:** No confirmed compromise. The Microsoft 365 and Graph coverage gaps plus unresolved alert/IPv6 findings prevent a full all-clear. No response actions were taken.

![Decision diagram: supported, not supported and inconclusive](diagrams/proactive-threat-hunt-decision.png)
