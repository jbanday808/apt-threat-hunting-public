# TheHive-style incident report: Linux Cron forensics lab

**Title:** Verify an unexpected Linux scheduled job from a forensic image

**Category:** **CAT 0: Training and Exercises.** This is a lab classification under the [CJCSM 6510.01B training reference](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), not an operational incident report.

**Disposition:** Lab complete. The supplied records show the job ran. Approval remains unverified; no compromise was established.

**Summary:** On **December 14, 2026 HST (December 15 UTC for the Kali lab run)**, the **Cyber Threat Hunter** made a copy of a practice Linux disk image and confirmed its **SHA-256 fingerprint matched the source**. Using The Sleuth Kit, the analyst extracted **four files**: two scheduled-job definitions, an event log, and a change log. Session 81 linked a sign-in to the creation or modification of the `sync-check` job. A separate simulated record showed the job ran as root. The only approval ticket covered a different job, `approved-health`. The working image passed its final integrity check. No live host was investigated.

## Alert → Evidence → Verdict → Action

| Simulated time (Dec. 14, UTC) | Finding |
| --- | --- |
| 11:58 | `svc-maint` signed in under session 81. The record identifies the account, not the person using it. |
| 12:04 | The same session wrote `sync-check`. |
| 12:05 | A process-start record showed Cron running the job as root. |
| 12:05:07 | Alert `SOC-017` flagged the job. |

**Verdict:** The evidence supports scheduled execution in the simulation. The lab command was harmless. The available records do not establish who authorized the change, an attacker’s involvement, or any operational impact. [MITRE ATT&CK T1053.003: Cron](README.md#mitre-attck-mapping) explains the behavior being investigated; it does not change the CAT 0 disposition.

**Next action:** In a real investigation, the incoming watch would ask the Linux system owner to verify the change and session, then record the finding in the case.

**Closure decision:** Close the training exercise only. No containment, eradication, or recovery was performed or required.

[Forensic walkthrough](README.md) · [Evidence screenshots](README.md#screenshots-from-the-rerun)
