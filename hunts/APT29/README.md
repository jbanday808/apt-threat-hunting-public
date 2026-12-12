# APT29 proactive threat hunt

**Status:** Public-source review complete. Internal log validation is pending. Local exposure and impact have not been assessed.

## Start here

| Goal | Open |
| --- | --- |
| Review the findings | [Public-source report](public-threat-hunt-2026-12-06.md) · [Leadership briefing](deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx) |
| Run a read-only hunt | [Full playbook](proactive-hunt-playbook.md) · [SPL and KQL query desk](queries/README.md) |
| Learn SPL from scratch | [Step-by-step Splunk threat hunt](beginner-spl-walkthrough.md) |
| Practice or set up a lab | [Setup guide](setup-guide.md) · [Offline Zeek lab](zeek/) · [Jira practice](beginner-hunt-and-jira.md) |
| Fix Splunk forwarding | [Troubleshooting runbook](troubleshooting-runbook.md) |
| Browse supporting materials | [Reference library](reference/README.md) · [Word and PowerPoint files](deliverables/) |

## Run in this order

1. **Scope one campaign.** For [Poisoned Source](iocs/poisoned-source.md), start with mobile DNS or web coverage. For [CaptiveCrunch](iocs/README.md), start with identity and directory audit records. Crop Up remains public context only.
2. **Prove coverage.** Record authorized assets, sources, UTC dates and gaps. Match a known benign event in the original source and SIEM. Windows and Sysmon alone do not cover mobile browsing.
3. **Search and corroborate.** Search approved logs and validate leads against original records and an independent source. Do not contact published indicators. A match is a lead, not proof of compromise or attribution.
4. **Report and hand off.** Say “no matches in records reviewed” only after verifying coverage. Otherwise record “not assessed” or “inconclusive,” with an owner and next check. Keep real evidence out of GitHub.
