# TheHive-style incident report: Linux Cron forensics lab

**What is a TheHive-style incident report?** A structured report used to document an investigation. For example, an analyst may record the evidence reviewed, verified results and anything still unknown. This lab uses the reporting format and does not establish a live TheHive deployment.

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51). No live system was investigated.

**Summary:** On **December 14, 2026 HST (December 15 UTC)**, the Cyber Threat Hunter verified a practice Linux disk image using SHA-256 and extracted four files with The Sleuth Kit. Session 81 linked a sign-in to the file change. A separate simulated log showed the `sync-check` job ran as root. The only approval ticket covered a different job, `approved-health`. This activity was classified as **CAT 0: Training and Exercises**.

## The 5 Ws

- **Who:** The Cyber Threat Hunter reviewed the evidence. The simulated logs identify the `svc-maint` account, but not the person using it.
- **What:** Alert `SOC-017` flagged `sync-check`, a scheduled Linux job. A separate log showed it ran as root.
- **When:** The alert was recorded at **12:05:07 UTC on December 14, 2026** in the simulated timeline. The Kali review took place December 14 HST (December 15 UTC).
- **Where:** The simulated host was `linux-lab-01`. The analyst worked from a verified practice disk image in Kali, not a live host.
- **Why:** The watch needed to know whether the job ran and whether it was approved. The logs showed it ran, but why the job was added and whether it was approved remained unknown.

**Alert timeline (simulated, December 14 UTC):** 11:58 sign-in → 12:04 job file updated → 12:05 job ran → 12:05:07 alert `SOC-017`.

## Evidence and limitations

**How to read the results:** What was found describes the available evidence. What it means explains what that evidence supports and what remains uncertain.

| Check | What was found | What it means |
|---|---|---|
| Evidence integrity | The practice image passed its final SHA-256 check. | The working image was preserved. |
| File recovery | Four selected files were extracted. | The intended training evidence could be examined. |
| Simulated timeline | Session 81 linked the sign-in and file change; a separate record showed the job ran. | The supplied training records support the sequence of events. |
| Approval | The recorded ticket approved a different job. | The investigated job's authorization remained unknown. |

**Root Cause Analysis (RCA):** The cause of the investigated job's addition and its authorization were not established. No real incident was investigated. In a real case, the system owner would need to validate the job and approval records.

**Disposition:** Lab complete. The simulated logs show the job ran, but its approval was unverified and no compromise was established. The working image passed its final integrity check.

**Next action:** In a real case, ask the Linux system owner to verify the job and session before closing the alert.

[Forensic walkthrough](../../digital-forensics/linux-dfir-cron/README.md) · [MITRE ATT&CK mapping](../../digital-forensics/linux-dfir-cron/README.md#mitre-attck-mapping) · [Evidence screenshots](../../digital-forensics/linux-dfir-cron/README.md#screenshots-from-the-rerun)
