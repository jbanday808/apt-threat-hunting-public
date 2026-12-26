# MITRE ATT&CK mapping: email phishing awareness lab

**What is MITRE ATT&CK?** MITRE ATT&CK is a reference that describes known attacker behaviors. For example, it includes a technique for using a valid account without authorization. A tactic is the attacker's goal; a technique is how that goal may be pursued. A mapping alone does not prove local activity.

[Back to the lab guide](README.md) · [Proactive threat hunt](proactive-threat-hunt.md) · [Incident response and mitigation](../../incident-response/defender-email-awareness/incident-response.md)

MITRE ATT&CK gives analysts common names for adversary behavior. Map the behavior supported by the evidence, not the name of the alert. This **CAT 0: Training and Exercises** lab confirmed receipt of an authorized preview and delivery of a separate harmless control. **No adversary technique was confirmed.**

| Technique | When it would fit a real case | What this lab supports |
| --- | --- | --- |
| [T1566.002: Spearphishing Link](https://attack.mitre.org/techniques/T1566/002/) | A targeted phishing email contains a verified malicious link. This describes the attempt, even if nobody clicks. | Scenario reference only. The preview was authorized, and the separate control had no link. |
| [T1566.001: Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) | A targeted phishing email carries a verified malicious attachment. | Not observed. The control did not contain an attachment. |
| [T1204.001: User Execution: Malicious Link](https://attack.mitre.org/techniques/T1204/001/) | Corroborated evidence ties a user’s interaction with a malicious link to an execution attempt. A message-delivery record does not show that a user clicked. | Not observed. The lab did not verify a click, execution, or compromise. |

Record the technique ID, supporting evidence, and what is still unknown. Keep exercise examples separate from findings in a real incident.
