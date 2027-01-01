# Incident Response

[Repository home](../README.md)

**What is incident response?** Investigating, containing and documenting threats to limit harm and verify recovery.

## Microsoft Defender case reports

| Case | Key outcome |
|---|---|
| [ID 2 – WannaCry](wannacry/incident-report.md) | One resolved Medium alert; Benign Positive – Security Testing; four file evidence entries still Active. |
| [ID 3 – Multiple threat families](defender-lab-alert-triage/incident-report.md) | 40 alerts; 69 prevented evidence entries; reported closed. |
| [ID 4 – Attack disruption](defender-attack-disruption/incident-report.md) | Confirmed isolation; two resolved High alerts; Not Set classification. |
| [ID 5 – Suspicious activity](defender-suspicious-endpoint-activity/incident-report.md) | Two resolved High alerts; Benign Positive – Security Testing. |

## HTB SOC Range case reports

| Case | Key outcome |
|---|---|
| [SOC220 – Big Head ransomware investigation](soc220-big-head-ransomware/incident-report.md) | HTB SOC Range; Critical True Positive; 86% simulator success, score 30; targeted Startup remediation verified, full scan pending. |
| [SOC343 – WinRAR zero-day investigation](soc343-winrar-zero-day/incident-report.md) | 100% simulator success, score 40; Critical True Positive; targeted eradication and containment verified. |
| [SOC337 – Lazarus phishing investigation](soc337-lazarus-phishing/incident-report.md) | 100% simulator success; True Positive; malicious archive verified; email deleted and endpoint contained. |

## Step-by-step guides

| Report | Focus |
|---|---|
| [Patchwork / QuasarRAT](patchwork/incident-report.md) | Endpoint evidence and coverage limits |
| [BLINDINGCAN](blindingcan/incident-report.md) | Benign research exercise |
| [DeskRAT](deskrat/incident-report.md) | Shortcut investigation |
| [Storm-3429](storm-3429/incident-report.md) · [O-UNC-103](o-unc-103/incident-report.md) | Cloud identity hunts |
| [APT29 training](APT29/example-incident-report.md) | Synthetic response |
| [ClearFake](clearfake-amatera/incident-report.md) | Packet evidence |
| [Defender email](defender-email-awareness/incident-report.md) | Email investigation |
| [HashWhisker](hashwhisker/incident-report.md) · [njRAT](njrat/incident-report.md) · [RKPRootkit](rkprootkit/README.md) | Endpoint and forensic evidence |
| [Linux cron lab](linux-dfir-cron/incident-report.md) · [Windows disk and memory](windows-dfir/README.md) | Forensic training |
| [SOC escalation](../threat-hunt/soc-escalation/README.md) | Synthetic handoff |

[Incident report template](../templates/incident-report.md). Case closure does not prove complete recovery.
