# TheHive-style incident report: Synthetic disk forensics lab

**What is a TheHive-style incident report?** A structured report used to document an investigation. For example, an analyst may record the evidence reviewed, verified results and anything still unknown. This lab uses the reporting format and does not establish a live TheHive deployment.

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a lab label. No live disk or production incident was investigated.

**Summary:** On **December 19, 2026 HST (December 19 UTC)**, the Senior Forensic Analyst created a synthetic Ext2 image on Kali, recorded its SHA-256, and opened it in Autopsy 2.24. After the review, Kali returned `training.img: OK`. The Windows copy matched the same SHA-256 baseline in PowerShell. FTK Imager 8.3.1.6 then displayed the same known file and text as Autopsy. The activity was classified as **CAT 0: Training and Exercises**.

## The 5 Ws

- **Who:** The Senior Forensic Analyst created, verified, transferred and examined the image. No user or adversary was under investigation.
- **What:** A synthetic disk image contained `training-note.txt`. Both tools displayed **“DFIR training evidence: review complete.”**
- **When:** The exercise ran on **December 19, 2026 HST**. The file's timestamps reflect fixture creation, not a security event.
- **Where:** A Kali lab VM hosted the original image and Autopsy case. A Windows lab VM hosted the verified copy and FTK preview.
- **Why:** Test whether two tools could read the same file from copies that matched the recorded checksum.

**Evidence timeline:** Create and hash the image → inspect the note in Autopsy → verify the Kali image → transfer to Windows → match SHA-256 → preview the same note in FTK Imager. There was no security alert.

## Evidence and limitations

**How to read the results:** What was found describes the available evidence. What it means explains what that evidence supports and what remains uncertain.

| Check | What was found | What it means |
|---|---|---|
| Kali image | SHA-256 matched after Autopsy review. | The checked image was preserved. |
| Windows copy | SHA-256 matched before FTK review. | The copy matched the source fingerprint. |
| Tool comparison | Autopsy and FTK Imager displayed the same training note. | Both could read the intended file. |
| Limitation | No Windows post-preview checksum was recorded. | The final Windows integrity check was not verified. |

**Root Cause Analysis (RCA):** Not applicable to a production incident. This was a controlled disk-forensics exercise, not an attack. The separate Autopsy warning did not prevent access to the known note.

**Disposition:** Lab complete. The Kali post-review checksum matched, and the Windows copy matched before FTK review. An Autopsy warning on the separate `$OrphanFiles` entry did not prevent reading the note; a Windows post-preview checksum was not separately verified. No compromise was established.

**Next action:** Retain the practice evidence and verification notes privately. In a real case, document custody and verify the working copy before analysis.

**MITRE ATT&CK mapping:** None. This exercise verified evidence handling, not attacker behavior.

[Forensic walkthrough](../../digital-forensics/windows-dfir/disk/README.md) · [DFIR case index](../../digital-forensics/windows-dfir/README.md)
