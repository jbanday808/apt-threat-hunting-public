# Preventive mitigations

**Author:** James Banday

[Proactive threat hunt](../README.md) · [MITRE ATT&CK mapping](../mitre-attack/README.md) · [Incident response actions](../incident-response/incident-response.md)

**Goal:** Reduce the risk of compromised identities accessing Microsoft resources before an incident occurs.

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

**Lab outcome:** No production mitigation changes were performed. Review proposed controls with the authorized tenant owner and follow the approved change process.
