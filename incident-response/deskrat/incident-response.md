# Seven-step incident response (if compromise is confirmed)

**What is incident response?** Incident response is the process of investigating and addressing a confirmed security incident. For example, an authorized response may include isolating an affected computer, preserving evidence and verifying safe recovery. Recommendations are not completed actions until verified.

Use this process if corroborated evidence establishes unauthorized activity associated with DeskRAT. The original static analysis identified the delivery shortcut only. No Windows DFIR, malware execution, incident response or remediation was performed.

| Step | Action / what to look for | Tools | Recommendation |
|---|---|---|---|
| 1. Preparation | Confirm response authority, contacts, approved procedures and logging. | Defender XDR, Sysmon, Sentinel/Splunk, TheHive-style case, playbook | Verify endpoint, DNS, email and network records; confirm evidence and recovery readiness. |
| 2. Detection and reporting | Validate suspicious alerts, exact hash matches and delivery-related indicators. | Defender XDR, Sentinel/Splunk, SHA-256, LNKInfo, ExifTool, VirusTotal | Open a case, preserve original records and timestamps, notify the incident lead. |
| 3. Triage and analysis | Determine affected endpoints, whether the shortcut was opened, related processes, network activity and signs of unauthorized changes. | EDR, Sysmon, email logs, SIEM, approved forensic tools, MITRE ATT&CK | Confirm scope and severity; distinguish reported capabilities from verified evidence. |
| 4. Containment | Stop continuing confirmed malicious activity while minimizing disruption. | Defender for Endpoint/EDR, network controls, incident lead, system owner | Isolate affected computers if evidence warrants it; restrict verified malicious destinations and preserve evidence. |
| 5. Eradication and remediation | Remove confirmed malicious files or unauthorized persistence and correct weaknesses. | EDR, endpoint administration, identity management, change management | Quarantine confirmed threats; rotate exposed credentials when warranted; reimage only if system integrity cannot be established after evidence preservation. |
| 6. Recovery and validation | Verify restored service, legitimate access and endpoint health. | Defender XDR, Sentinel/Splunk, approved backups, service owner | Restore from trusted resources with approval; monitor for recurrence. |
| 7. Lessons learned | Record the timeline, confirmed root cause, limitations and follow-ups. | Case tracking, SIEM analytics, MITRE ATT&CK, response playbook | Test and tune detections using benign data; resolve logging gaps and assign owners. |

**Evidence:** Review the verified file hash, shortcut metadata and existing authorized telemetry. A reputation or file match alone does not establish compromise. No KQL/SPL searches or production actions were performed in the original static analysis.

[Incident report](incident-report.md) · [Static analysis walkthrough](../../static-analysis/deskrat/README.md) · [MITRE ATT&CK mapping](../../malware/deskrat/mitre-attack/README.md) · [CISA incident response playbooks](https://www.cisa.gov/sites/default/files/publications/Cybersecurity_Incident_Vulnerability_Response_Playbooks_508C.pdf)
