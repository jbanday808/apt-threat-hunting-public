# APT29 Threat Hunting

A public-source APT29 / Midnight Blizzard hunt, with read-only SPL and KQL and a synthetic SOC exercise.

**Status:** Public-source review complete. Internal log validation is pending. Local exposure and impact have not been assessed.

## Start here

| I want to… | Open |
| --- | --- |
| See the conclusions and the next decision | [Public threat-hunt report](hunts/APT29/public-threat-hunt-2026-12-06.md) |
| Run a hunt on logs I’m authorized to search | [APT29 hunt workflow](hunts/APT29/README.md) |
| Learn SPL from scratch | [Step-by-step Splunk threat hunt](hunts/APT29/beginner-spl-walkthrough.md) |
| Practice without production access | [Synthetic SOC investigation and handoff](labs/soc-escalation/README.md) |
| Set up a lab or fix Splunk | [Beginner setup](hunts/APT29/setup-guide.md) · [Troubleshooting](hunts/APT29/troubleshooting-runbook.md) |

**First time?** Start with the synthetic SOC investigation. Review an automated verdict, build a timeline, record an escalation, and hand off the next check. The [Jira walkthrough](hunts/APT29/beginner-hunt-and-jira.md) includes a case template; Jira is optional.

## Reference

[Query desk](hunts/APT29/queries/README.md) · [Leadership briefing](hunts/APT29/deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx) · [Word runbook](hunts/APT29/deliverables/APT29_Threat_Hunting_Runbook.docx)

Search only approved logs. Don't visit or probe published indicators. Keep real logs, credentials, and case records out of GitHub.

**James Banday** · Threat Hunting, Detection Engineering, and Incident Response
