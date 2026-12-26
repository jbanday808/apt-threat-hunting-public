# MITRE ATT&CK mapping

**What is MITRE ATT&CK?** MITRE ATT&CK is a reference that describes known attacker behaviors. For example, it includes a technique for using a valid account without authorization. A tactic is the attacker's goal; a technique is how that goal may be pursued. A mapping alone does not prove local activity.

The following techniques are reported by [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/) for Storm-3429. The local hunt considered the behaviors; **none was confirmed as adversary activity**.

| Tactic | Technique | Plain meaning | Hunt status |
|---|---|---|---|
| Initial access | [T1199 – Trusted Relationship](https://attack.mitre.org/techniques/T1199/) | Abuses trusted vendor integration access | Ivanti name and exposure review; not confirmed |
| Initial access | [T1078.004 – Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/) | Uses existing cloud credentials | Application sign-ins and IOC checks; not confirmed |
| Persistence | [T1098.001 – Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/) | Adds new application credentials to preserve access | Audit operations and property review; not confirmed |
| Credential access | [T1552.008 – Unsecured Credentials: Chat Messages](https://attack.mitre.org/techniques/T1552/008/) | Searches communications for exposed secrets | Campaign-reported mapping; mailbox contents not assessed |
| Credential access | [T1555.006 – Cloud Secrets Management Stores](https://attack.mitre.org/techniques/T1555/006/) | Accesses stored cloud secrets | Key Vault audit coverage unavailable; not assessed |
| Discovery | [T1087.004 – Cloud Account Discovery](https://attack.mitre.org/techniques/T1087/004/) | Lists cloud identities | Graph requests reviewed; unauthorized discovery not confirmed |
| Discovery | [T1069.003 – Cloud Groups](https://attack.mitre.org/techniques/T1069/003/) | Lists groups and roles | Graph requests reviewed; unauthorized discovery not confirmed |
| Discovery | [T1580 – Cloud Infrastructure Discovery](https://attack.mitre.org/techniques/T1580/) | Identifies cloud resources | Azure Activity coverage limited; not assessed |
| Collection | [T1114.002 – Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/) | Retrieves cloud email | Mailbox GETs reviewed; unauthorized collection not confirmed |
| Collection | [T1119 – Automated Collection](https://attack.mitre.org/techniques/T1119/) | Repeated automated collection | Graph grouping; unauthorized collection not confirmed |

The mapping for T1552.008 reflects campaign reporting; the hunt did not establish chat-message access. See [incident report](../../../incident-response/storm-3429/incident-report.md).
