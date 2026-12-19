# MITRE ATT&CK mapping: njRAT lab hunt

[Back to the proactive hunt](README.md) · [Figures 1–14](evidence.md) · [Incident report](incident-report.md)

**Bottom line:** No adversary technique was confirmed on the Windows lab VM. The table maps published njRAT family behaviors to defensive leads and describes what the lab evidence actually supports. MITRE identifies the Windows malware as [njRAT (S0385)](https://attack.mitre.org/software/S0385/); that reference is not attribution of local activity.

| Technique | Family context and lab evidence | Status / evidence needed |
| --- | --- | --- |
| [T1071.001 · Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | ATT&CK reports njRAT use of HTTP for command-and-control. The sample contains HTTP/HTTPS URL strings ([Figure 6](evidence.md#figure-6-embedded-utf-16-hostname-leads)); reputation for one URL is shown in Figure 7. No exact hostname matched the three available DNS records. | **Static lead only.** Establish a process-linked HTTP exchange before attributing web-protocol behavior. Historical connections were not assessed. |
| [T1547.001 · Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) | ATT&CK documents startup persistence for the family. The lab output did not verify a complete startup-key path or a registry write linked to the sample. | **Family context only.** Confirm a process-linked change to an actual autostart key or folder. An incomplete registry string is insufficient. |
| [T1059.001 · PowerShell](https://attack.mitre.org/techniques/T1059/001/) | ATT&CK documents PowerShell use by njRAT. The PowerShell records in Figures 12–14 were generated deliberately as benign logging controls. The exact sample hash was not found in the reviewed process events. | **Not observed as adversary activity.** Verify command content, process lineage, and linkage to the sample before mapping it. |
| [T1041 · Exfiltration Over C2 Channel](https://attack.mitre.org/techniques/T1041/) | ATT&CK documents family-level use of a control channel for data transfer. Neither the static strings, the URL reputation report, nor the benign connection shows data leaving an affected host. | **Family context only.** Requires evidence of data leaving through a verified attacker-controlled channel. |

The YARA result identifies a static file pattern; it does not prove an ATT&CK technique occurred. The verified benign Event 3 demonstrates delivery of one record to Splunk and is not mapped as attacker behavior. Initial access and incident root cause were not established.
