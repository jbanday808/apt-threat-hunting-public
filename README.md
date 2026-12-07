# APT Threat Hunting

This project uses attributed public reporting on real APT29 activity. It does not contain internal case records or claim a confirmed incident in a customer or employer environment.

**APT29 / Midnight Blizzard is a proactive threat hunt.** It starts with public threat intelligence rather than a local alert. This repo documents the public-source review, read-only searches for authorized use, and the incident response playbook.

**Hunt status:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

## Proactive Threat Hunting

Proactive threat hunting means looking for signs of malicious activity without waiting for an alert. Start with a specific hypothesis, verify that authorized logs cover the activity you’re looking for, and run read-only searches. Cross-check any leads and document what the evidence supports, including gaps that limit your conclusion.

## APT29 / Midnight Blizzard

**APT29**, also called **Midnight Blizzard** or **Cozy Bear**, is a cyberespionage group linked to Russia’s Foreign Intelligence Service. It has targeted governments, diplomatic organizations, and technology providers. Public reporting describes impersonation, stolen sign-in credentials or tokens, and abuse of trusted cloud apps to reach email and other sensitive data. [MITRE ATT&CK](https://attack.mitre.org/groups/G0016/) · [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/)

This public portfolio shows how to turn threat intelligence into read-only hunts across identity, mailbox, and endpoint logs. An indicator match is a lead, not proof of compromise or attribution.

**Conduct the hunt:** Follow the [step-by-step guide from OSINT to the leadership decision](hunts/APT29/proactive-hunt-playbook.md). It includes [Zeek commands](hunts/APT29/zeek/commands.md), the [SPL and KQL query desk](hunts/APT29/queries/), [Poisoned Source malware and CVEs](hunts/APT29/iocs/poisoned-source-cves.md), and a [worked training report](hunts/APT29/training-hunt-report.md) with an [editable PowerPoint readout](hunts/APT29/APT29_Training_Hunt_Readout.pptx).

**Start with the [December 6, 2026 public-source hunt report](hunts/APT29/public-threat-hunt-2026-12-06.md).** It separates three threads: a November 28 sighting reported by CYFIRMA, Sekoia’s **Poisoned Source** mobile campaign, and Microsoft’s **CaptiveCrunch** identity and endpoint campaign. The reported entry of 18 Poisoned Source indicators into Sentinel is documented separately from local hunt results.

- [APT29 references](hunts/APT29/references.md): campaign reports, IOC tables, technical documentation, and response guidance.
- [APT29 telemetry and log sources](hunts/APT29/telemetry-and-log-sources.md): what to search for each campaign, how to verify coverage, and what each source can prove.
- [Zeek logs for the APT29 hunt](hunts/APT29/zeek/): practice distinguishing a DNS lookup from a TLS connection or HTTP request using synthetic logs.
- [MITRE ATT&CK mapping](hunts/APT29/mitre-attack-mapping.md): techniques, telemetry, and evidence limits.
- [Hunt validation and handoff checklist](hunts/APT29/hunt-validation-checklist.md): verify coverage and record a defensible outcome.
- [Where to use or add the IOCs in Defender](hunts/APT29/iocs/defender-indicator-guide.md), with annotated steps and portal screenshots.
- [Start in Microsoft Defender Advanced Hunting](hunts/APT29/defender-advanced-hunting.md) for the step-by-step endpoint walkthrough.
- [Start the hunt](hunts/APT29/README.md), with read-only KQL and SPL searches and instructions for running them.
- [Download the Word runbook](hunts/APT29/APT29_Threat_Hunting_Runbook.docx).
- [Incident response and mitigation playbook](hunts/APT29/incident-response-and-mitigation.md).
- [Public-source leadership briefing (PowerPoint)](hunts/APT29/APT29_Leadership_Threat_Hunt_Brief.pptx) and [reusable incident report template](templates/incident-report.md) with a [completed public-source example](templates/incident-report.md#complete-example-apt29-informed-incident-report).

Use only on authorized telemetry. Do not commit credentials, customer logs, clinical data, or production incident artifacts. Match behavior to evidence before escalating; a technique match does not prove actor attribution.

# Author

**James Banday**

Threat Hunting | Detection Engineering | Incident Response | SIEM Engineering | Network Defense | Zero Trust Architecture
