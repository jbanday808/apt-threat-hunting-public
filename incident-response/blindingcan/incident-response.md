# Seven-step incident response (if a real incident is confirmed)

[Incident report](incident-report.md) · [Walkthrough](../../malware/blindingcan/README.md)

No production response occurred during the training exercise. If evidence confirms an actual backdoor incident, follow authorized procedures.

| Step | Action and what to look for | Tools / recommended measures |
|---|---|---|
| 1. Preparation | Establish authority, scope, contacts and logging. | IR playbook, EDR, SIEM, tested backups |
| 2. Detection and reporting | Validate suspicious alerts and record verified indicators. | Defender XDR, Sentinel/Splunk, case management |
| 3. Triage and analysis | Identify affected hosts; distinguish file presence from execution and access. | Endpoint logs, network records, IDA/Ghidra static evidence |
| 4. Containment | Isolate confirmed affected devices as approved and preserve evidence. | EDR, network controls |
| 5. Eradication and remediation | Remove confirmed malicious components; correct weaknesses and rotate exposed access as approved. | Security tools, vulnerability and identity management |
| 6. Recovery and validation | Restore from trusted backups and verify safe service operation. | EDR, SIEM, backup and recovery |
| 7. Lessons learned | Document timeline, cause if established, limitations and detection improvements. | Incident report, MITRE ATT&CK, updated playbooks |

**Root cause:** No local BLINDINGCAN intrusion was assessed. The research report did not establish the original access method in the primary case. Do not invent a cause. [Research](https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain)
