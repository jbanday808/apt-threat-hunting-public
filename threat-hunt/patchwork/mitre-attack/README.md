# MITRE ATT&CK mapping: QuasarRAT

[Back to walkthrough](../README.md) · [Incident report](../../../incident-response/patchwork/incident-report.md)

**What is MITRE ATT&CK?** A reference that organizes common attacker behaviors. For example, it describes opening a malicious file and creating scheduled tasks separately. A mapped behavior does not identify a particular threat actor by itself.

| Tactic | Technique | Meaning | Local evidence |
|---|---|---|---|
| Execution | [T1204.002 – User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/) | A user opens a suspicious file. | Observed authorized lab launch in Noriben; not a real unauthorized intrusion. |
| Persistence | [T1053.005 – Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) | A recurring task may start a program later. | Defender reported a task and related artifacts; registration and successful task execution not independently verified. |

No external control, credential theft, persistence execution or production compromise was established. [MITRE Patchwork](https://attack.mitre.org/groups/G0040/) and [QuasarRAT](https://attack.mitre.org/software/S0262/) describe broader reported behavior, not confirmed lab activity.
