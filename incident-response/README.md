# Incident Response

[Repository home](../README.md)

**What is incident response?** Incident response means identifying, documenting and addressing a security incident to reduce harm. For example, when an endpoint alert is confirmed, an analyst can preserve evidence, coordinate containment and verify recovery.

## Step-by-step guides

| Investigation | What the analyst did |
|---|---|
| [ID 5 – Suspicious activity incident on one endpoint](defender-suspicious-endpoint-activity/incident-report.md) | Two high-severity EDR alerts; case closed as Benign Positive – Security Testing; both alerts resolved; root cause unverified. |
| [ID 4 – Compromised device (attack disruption)](defender-attack-disruption/incident-report.md) | Verified automatic isolation and automatic case closure; category Suspicious Activity; classification Not Set. |
| [ID 3 – Multiple threat families detected including Ransomware](defender-lab-alert-triage/incident-report.md) | Reviewed 40 alerts, 69 evidence records, prevention and quarantine status, separate isolation, and closure criteria. |
| [Patchwork / QuasarRAT](patchwork/incident-report.md) | Local evidence, Defender removal, root cause and cloud-hunt limitations. |
| [ID 2 – WannaCry ransomware](wannacry/incident-report.md) | One resolved Medium alert; Benign Positive – Security Testing; exact case timeline, 61 priority score, and four file evidence entries still marked Active. |
| [BLINDINGCAN research analyzer](blindingcan/incident-report.md) | Benign published-research training report. |
| [DeskRAT](deskrat/incident-report.md) | Shortcut analysis and incident response recommendations. |
| [Storm-3429 / Ivanti ITSM](storm-3429/incident-report.md) | Cloud identity investigation and scoped findings. |
| [O-UNC-103 / ARTEX](o-unc-103/incident-report.md) | Cloud identity hunting, evidence and outcome. |
| [APT29 training scenario](APT29/example-incident-report.md) | Synthetic example and response playbook. |
| [ClearFake / ACR-Amatera](clearfake-amatera/incident-report.md) | Packet-based investigation findings. |
| [Defender email investigation](defender-email-awareness/incident-report.md) | Training email investigation report. |
| [HashWhisker](hashwhisker/incident-report.md) | Scoped file-hash and endpoint investigation. |
| [njRAT](njrat/incident-report.md) | Evidence, limitations and response. |
| [RKPRootkit](rkprootkit/README.md) | Separate static, forensic and hunting reports. |
| [Linux cron forensic lab](linux-dfir-cron/incident-report.md) | Synthetic evidence report. |
| [Windows disk and memory](windows-dfir/README.md) | Separate disk and memory training reports. |
| [SOC escalation](../threat-hunt/soc-escalation/README.md) | Synthetic incident triage and handoff. |

**How to use this section:** Open a guide to find its commands, evidence, findings and limitations. Detailed guides are organized by discipline; shared evidence and case overviews remain available in the original case folders.
