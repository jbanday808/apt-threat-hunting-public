# Cybersecurity Portfolio: Threat Hunt, Digital Forensics, and Malware

[Threat Hunt](threat-hunt/README.md) · [Digital Forensics](digital-forensics/README.md) · [Malware Analysis](malware/README.md)

A public-source APT29 / Midnight Blizzard hunt, with read-only SPL and KQL and a synthetic SOC exercise.

**Hunt status:** Public-source review complete. Local exposure and impact have not been assessed; campaign-window log coverage is still unverified.

**Lab milestone (December 12, 2026):** Verified Windows DNS delivery to Splunk and [one controlled handset DNS capture, manual import, and exact-match test](threat-hunt/APT29/beginner-spl-walkthrough.md#7-optional-practice-capture-one-phone-dns-query-and-import-it). [Read the analyst handoff](templates/incident-report.md#december-12-follow-up-handset-dns-lab-validation).

**AndroSnitch checkpoint:** The [public SHA-256 was verified in Sentinel](threat-hunt/APT29/iocs/defender-indicator-guide.md#8-verify-a-standalone-androsnitch-indicator). The Splunk lab confirmed an Android telemetry gap for October 10–November 4, 2026 UTC, so historical exposure remains **not assessed**. See the [sanitized screenshot index](threat-hunt/APT29/assets/defender/README.md#androsnitch-and-hunt-coverage).

**Identity lab checkpoint:** Entra sign-in export was configured, but delivery into Sentinel has not yet been verified. [Follow the beginner identity lab](threat-hunt/APT29/beginner-sentinel-identity-lab.md).

## Start here

| I want to… | Open |
| --- | --- |
| See the conclusions and the next decision | [Public threat-hunt report](threat-hunt/APT29/public-threat-hunt-2026-12-06.md) |
| Run a hunt on logs I’m authorized to search | [APT29 hunt workflow](threat-hunt/APT29/README.md) |
| Learn SPL from scratch | [Step-by-step Splunk threat hunt](threat-hunt/APT29/beginner-spl-walkthrough.md) |
| Practice without production access | [Synthetic SOC investigation and handoff](threat-hunt/soc-escalation/README.md) |
| Set up a lab or fix Splunk | [Beginner setup](threat-hunt/APT29/setup-guide.md) · [Troubleshooting](threat-hunt/APT29/troubleshooting-runbook.md) |

**First time?** Use the step-by-step Splunk guide if you have Splunk, or start with the offline synthetic SOC investigation if you don’t. Both explain what to record and how to hand off the next check. The [Jira walkthrough](threat-hunt/APT29/beginner-hunt-and-jira.md) includes a case template; Jira is optional.

## Proactive Threat Hunting and Digital Forensics

| Start here | What you will learn | Findings |
| --- | --- | --- |
| [HashWhisker proactive threat hunt](threat-hunt/hashwhisker/README.md) | Check coverage, hunt an exact SHA-256, and evaluate reported infrastructure without contacting it. | [Hunt report](threat-hunt/hashwhisker/incident-report.md) |
| [Digital forensics: Autopsy, FTK Imager, and Volatility](digital-forensics/windows-dfir/README.md) | Verify a synthetic disk image, compare tool previews, and find a known process in a lab memory capture. | [Disk report](digital-forensics/windows-dfir/disk/incident-report.md) · [Memory report](digital-forensics/windows-dfir/memory/incident-report.md) |

The forensic training outcomes and the HashWhisker hunt are independent. No production incident was confirmed.

## RKPRootkit training case

[Digital forensics](digital-forensics/rkprootkit/README.md) · [Static analysis and Windows monitoring](malware/rkprootkit/README.md) · [Proactive threat hunt](threat-hunt/rkprootkit/README.md)

This lab separates file identification, a Defender quarantine, evidence preservation and driver-load coverage. No driver execution or compromise was confirmed.

## Separate lab case studies

[ClearFake ClickFix proactive threat hunt](threat-hunt/clearfake-amatera/README.md) uses Zeek, Wireshark, and Suricata on a published Windows training capture. Includes an evidence timeline and positive and negative detection tests.

[Proactive njRAT threat hunt](malware/njrat-incident-response/README.md) documents real Kali static analysis and a read-only Splunk hunt on one Windows lab host. It is separate from APT29 and did not identify a confirmed incident.

[Linux forensic imaging and cron investigation](digital-forensics/linux-dfir-cron/README.md) walks beginners through acquiring a synthetic ext4 image, verifying hashes, extracting artifacts with The Sleuth Kit, and documenting a SOC handoff.

[Phishing awareness and email investigation lab](threat-hunt/defender-email-awareness/README.md) shows how to verify a harmless email in Defender and search a manually imported delivery record in Splunk.

## Reference

[Query desk](threat-hunt/APT29/queries/README.md) · [Leadership briefing](threat-hunt/APT29/deliverables/APT29_Leadership_Threat_Hunt_Brief.pptx) · [Word runbook](threat-hunt/APT29/deliverables/APT29_Threat_Hunting_Runbook.docx)

Search only approved logs. Don't visit or probe published indicators. Keep real logs, credentials, and case records out of GitHub.

**James Banday** · Threat Hunting, Detection Engineering, and Incident Response
