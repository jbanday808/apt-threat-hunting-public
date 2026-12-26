# MITRE ATT&CK mapping: ClearFake ClickFix / ACR-Amatera

**What is MITRE ATT&CK?** MITRE ATT&CK is a reference that describes known attacker behaviors. For example, it includes a technique for using a valid account without authorization. A tactic is the attacker's goal; a technique is how that goal may be pursued. A mapping alone does not prove local activity.

[Hunt walkthrough](../README.md) · [Incident report](../../../incident-response/clearfake-amatera/incident-report.md) · [Suricata rules](../../../detection-engineering/clearfake-amatera/rules/clearfake-hunt.rules)

This table describes what the **November 13, 2026 published Windows PCAP** can support. A campaign label is not an attribution. **Observed** means visible in this capture; **reported** is external context; **not established** means the available evidence does not show the behavior. None of the endpoint or exfiltration techniques below was confirmed by this review.

| Technique | What it means | What the evidence supports |
| --- | --- | --- |
| [T1204.004 · Malicious Copy and Paste](https://attack.mitre.org/techniques/T1204/004/) | A lure tricks someone into pasting and running a command. | **Reported campaign context.** The publisher describes ClearFake ClickFix. The PCAP does not show the CAPTCHA, clipboard interaction, or whether a user pasted or ran a command. |
| [T1059.001 · PowerShell](https://attack.mitre.org/techniques/T1059/001/) | An adversary uses PowerShell to run commands or scripts. | **Network clue, not process execution.** The GitLab HTTP request advertised Windows PowerShell 5.1. A client-controlled header cannot identify the executable or prove a script ran. |
| [T1102.001 · Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/) | A legitimate web service hosts information that points to C2 infrastructure. | **Externally reported; not established in this PCAP.** The [case-linked submission](https://threatfox.abuse.ch/ioc/2052962/) describes use of GitLab. Frame 217 confirms a same-path HTTPS redirect, not what the HTTPS response held or how it was used. Do not treat GitLab itself as malicious. |
| [T1105 · Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | Tools or files are brought into a compromised environment. | **Consistent with an inbound transfer; tool identity not established.** Zeek logged 6,559,210 responder bytes on TLS to a reported delivery hostname. That does not identify a file, prove where it was saved, or confirm it ran. |
| [T1071.001 · Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | An adversary uses web protocols for command and control. | **Infrastructure contact observed; C2 messages not verified.** One client established six TLS sessions to five reported follow-on hostnames on TCP 443. The handshakes and Suricata hostname matches show connections to those names, not the contents or purpose of encrypted exchanges. |
| [T1041 · Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) | Stolen information is sent over a command-and-control channel. | **Not established.** Relative byte counts and encrypted sessions do not identify stolen data. The six sessions carried mostly server-to-client data, which also does not rule out a smaller outbound transfer. |

**If reproducing in an authorized environment:** Use endpoint process-creation or PowerShell logs to corroborate execution, and approved proxy, EDR, file, or DLP evidence to corroborate transfer or data loss. Keep the raw evidence private and do not contact the indicators.

**Case references:** [Capture publisher](https://www.malware-traffic-analysis.net/2026/11/13/index.html) · [ThreatFox case-linked submission](https://threatfox.abuse.ch/ioc/2052962/) · [Verified packet and detection findings](../../../incident-response/clearfake-amatera/incident-report.md)
