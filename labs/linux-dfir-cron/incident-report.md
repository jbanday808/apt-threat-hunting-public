# TheHive-style incident report: Linux Cron forensics lab

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51). No live system was investigated.

**Summary:** On **December 14, 2026 HST (December 15 UTC)**, as part of a **CAT 0: Training and Exercises** lab, the Cyber Threat Hunter verified a practice Linux disk image using SHA-256 and extracted four files with The Sleuth Kit. Session 81 linked a sign-in to the file change. A separate simulated log showed the `sync-check` job ran as root. The only approval ticket covered a different job, `approved-health`.

**Alert timeline (simulated, December 14 UTC):** 11:58 sign-in → 12:04 job file updated → 12:05 job ran → 12:05:07 alert `SOC-017`.

**Disposition:** Lab complete. The simulated logs show the job ran, but its approval was unverified and no compromise was established. The working image passed its final integrity check.

**Next action:** In a real case, ask the Linux system owner to verify the job and session before closing the alert.

[Forensic walkthrough](README.md) · [MITRE ATT&CK mapping](README.md#mitre-attck-mapping) · [Evidence screenshots](README.md#screenshots-from-the-rerun)
