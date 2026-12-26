# Seven-step incident response: QuasarRAT
[Incident report](incident-report.md) · [Back to walkthrough](../../threat-hunt/patchwork/README.md)

**What is incident response?** A structured process for identifying, limiting and recovering from a security problem. This table is an authorized response guide, not a claim that all production actions occurred.

| Step | Action and what to look for | Tools / measures |
|---|---|---|
| 1. Preparation | Confirm approval, isolated lab, baseline, monitoring and backups. | Defender, Sysmon, VMware |
| 2. Detection and reporting | Validate exact hash, review alerts, preserve logs. | VirusTotal metadata, YARA, Defender |
| 3. Triage and analysis | Correlate process, file and scheduled-task evidence; establish coverage gaps. | Noriben, PowerShell, KQL, Ghidra |
| 4. Containment | Keep affected lab VM isolated; coordinate approved production isolation if applicable. | Network controls, EDR |
| 5. Eradication and remediation | Review Defender action and use approved recovery procedure. | Defender, known-clean snapshots |
| 6. Recovery and validation | Verify baseline, protection and scan completion; retain evidence copies. | Defender logs, file hashes |
| 7. Lessons learned | Document outcome, evidence limitations and detection validation. | Incident report, MITRE, YARA, KQL |

## Mitigations

- Maintain supported endpoint security, monitoring and tested backups.
- **Maintain a verified VM baseline.** After restoring the lab and confirming the completed Defender scan found zero threats, create a new recovery snapshot. Keep the VM isolated and use the snapshot as a starting point for the next authorized investigation.

![Figure 48: Post-restore baseline snapshot created.](../../threat-hunt/patchwork/screenshots/48_winhunt01_verified_baseline_snapshot.png)

*Figure 48: Baseline snapshot created December 26, 2026, at 11:18:26 AM HST. This is a recovery point, not a guarantee that every threat was detected.*

- Apply updates, restrict unapproved software and remove unnecessary administrative access.
- Preserve evidence before recovery; never reconnect a potentially compromised evidence system.
- Validate results before broad production detection or blocking changes.

The central [root cause analysis](incident-report.md#root-cause-analysis) avoids repeating findings.
