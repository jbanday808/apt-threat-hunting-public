# APT Threat Hunting

A proactive, public-source hunt for APT29 / Midnight Blizzard. The project starts with published threat intelligence, not a local alert. It includes read-only queries and a playbook for checking authorized logs.

**Hunt status:** Public-source review complete. Internal log validation pending. Local exposure and impact have not been assessed.

## Start here

**New to the repo?** Open the [beginner setup guide](hunts/APT29/setup-guide.md). Start with [no-account practice and Jira handoff](hunts/APT29/beginner-hunt-and-jira.md), or [build and verify a private Splunk lab](hunts/APT29/beginner-splunk-lab.md) first.

**[Senior SOC walkthrough](labs/soc-escalation/README.md).** A short synthetic case shows how I review an automated verdict, prioritize a mailbox investigation, document the escalation, and hand it to the next shift. The case includes a tested, read-only Python timeline helper and explicit limits on what automation can do.

| What you want to do | Where to go |
| --- | --- |
| Read the findings and next decision | [December 6, 2026 public-source report](hunts/APT29/public-threat-hunt-2026-12-06.md) · [Poisoned Source hunt walkthrough](hunts/APT29/training-hunt-report.md) · [Leadership briefing (PowerPoint)](hunts/APT29/APT29_Leadership_Threat_Hunt_Brief.pptx) |
| Plan a search | [Choose a campaign and follow the hunt workflow](hunts/APT29/README.md) · [Logs and evidence limits](hunts/APT29/telemetry-and-log-sources.md) · [Proactive Zeek workflow](hunts/APT29/zeek-lab-report.md) |
| Run a query | [KQL and SPL query desk](hunts/APT29/queries/) · [Setup and commands](hunts/APT29/setup-guide.md) · [Defender walkthrough](hunts/APT29/defender-advanced-hunting.md) |
| Check the indicators and evidence | [Campaign indicator packs](hunts/APT29/iocs/) · [Defender and Sentinel indicator guide](hunts/APT29/iocs/defender-indicator-guide.md) · [MITRE ATT&CK mapping](hunts/APT29/mitre-attack-mapping.md) |
| Report or hand off a finding | [Incident response and mitigation](hunts/APT29/incident-response-and-mitigation.md) · [Validation and turnover checklist](hunts/APT29/hunt-validation-checklist.md) · [Report template](templates/incident-report.md) |

## Proactive Threat Hunting

Start with a question you can test. Verify that the logs cover the devices and dates you care about. Search authorized records, cross-check any leads, and document what the evidence does and does not show. An indicator match is not proof of compromise or attribution.

## APT29 / Midnight Blizzard

APT29, also called Midnight Blizzard or Cozy Bear, is a cyberespionage group linked to Russia’s Foreign Intelligence Service. Public reporting describes targeting of government, diplomatic and technology organizations. [MITRE ATT&CK group profile](https://attack.mitre.org/groups/G0016/) · [Project references](hunts/APT29/references.md)

- **Poisoned Source:** Start with mobile DNS or web records and confirm off-network visibility. The reported intake of 18 published indicators is not a local match or a block.
- **CaptiveCrunch:** Check identity and endpoint records using its separate indicator pack.
- **Crop Up:** Public reporting provides context, but no campaign-specific indicators or detection details in the cited sighting.

## Optional practice

The [offline Zeek lab](hunts/APT29/zeek/), [worked lab report](hunts/APT29/synthetic-zeek-lab-report.md), and [training PowerPoint](hunts/APT29/APT29_Training_Hunt_Readout.pptx) use synthetic data. The [identity correlation control](hunts/APT29/lab/) is a separate exercise. None is evidence for the public-source report.

[Download the Word runbook](hunts/APT29/APT29_Threat_Hunting_Runbook.docx). Keep credentials, private logs, and production evidence in your approved case system, not GitHub.

# Author

**James Banday**

Threat Hunting | Detection Engineering | Incident Response | SIEM Engineering | Network Defense | Zero Trust Architecture
