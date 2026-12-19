# Investigation report: Synthetic filesystem image

[Disk walkthrough](README.md) · [DFIR overview](../README.md)

**Date:** December 19, 2026 HST. **Disposition:** Training complete. No production incident or real disk acquisition.

**Question:** Could two forensic tools locate and read the same known file from verified synthetic evidence?

| Evidence ID | Handling and finding |
| --- | --- |
| DISK-001 | An Ext2 filesystem image generated on an authorized Kali VM contained the harmless file `training-note.txt`. A SHA-256 baseline was recorded before examination. |
| DISK-001 / Kali review | Classic Autopsy 2.24 added it as a raw Ext2 volume and displayed the expected note. The separate `$OrphanFiles` parsing warning did not prevent reading the target file. Post-review verification returned `training.img: OK`. |
| DISK-001-W / Windows review | The transferred copy matched the Kali SHA-256 baseline in PowerShell. FTK Imager 8.3.1.6 recognized the Ext2 volume and displayed the same note: **DFIR training evidence: review complete.** |

**Finding:** The known file was readable in both tools. The Kali image matched its before-analysis checksum, and the Windows copy matched the same baseline before FTK preview.

**Limits:** This was a single generated filesystem, not an image of physical storage, a deleted-file recovery, or evidence about HashWhisker. The Windows post-preview checksum was not separately verified in the recorded walkthrough.

**Next action:** Close the training case. Keep the raw image and the original checksum register private. Reopen only to practice a specific new forensic question.
