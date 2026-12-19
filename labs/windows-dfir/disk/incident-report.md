# TheHive-style incident report: Synthetic disk forensics lab

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a lab label. No live disk or production incident was investigated.

**Summary:** On **December 19, 2026 HST (December 19 UTC)**, the Senior Forensic Analyst created a synthetic Ext2 image on Kali, recorded its SHA-256, and opened it in Autopsy 2.24. After the review, Kali returned `training.img: OK`. The Windows copy matched the same SHA-256 baseline in PowerShell. FTK Imager 8.3.1.6 then displayed the same known file and text as Autopsy. The activity was classified as **CAT 0: Training and Exercises**.

## The 5 Ws

- **Who:** The Senior Forensic Analyst created, verified, transferred and examined the image. No user or adversary was under investigation.
- **What:** A synthetic disk image contained `training-note.txt`. Both tools displayed **“DFIR training evidence: review complete.”**
- **When:** The exercise ran on **December 19, 2026 HST**. The file's timestamps reflect fixture creation, not a security event.
- **Where:** A Kali lab VM hosted the original image and Autopsy case. A Windows lab VM hosted the verified copy and FTK preview.
- **Why:** Test whether two tools could read the same file from copies that matched the recorded checksum.

**Evidence timeline:** Create and hash the image → inspect the note in Autopsy → verify the Kali image → transfer to Windows → match SHA-256 → preview the same note in FTK Imager. There was no security alert.

**Disposition:** Lab complete. The Kali post-review checksum matched, and the Windows copy matched before FTK review. An Autopsy warning on the separate `$OrphanFiles` entry did not prevent reading the note; a Windows post-preview checksum was not separately verified. No compromise was established.

**Next action:** Retain the practice evidence and verification notes privately. In a real case, document custody and verify the working copy before analysis.

**MITRE ATT&CK mapping:** None. This exercise verified evidence handling, not attacker behavior.

[Forensic walkthrough](README.md) · [DFIR case index](../README.md)
