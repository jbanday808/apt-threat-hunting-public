# Digital Forensics

[Repository home](../README.md)

**What is digital forensics?** Digital forensics is the process of collecting, protecting and examining evidence from computers to understand what happened. For example, an analyst can examine a saved log or a copy of a disk to identify relevant activity without changing the original.

**Why it matters:** Evidence must be collected and verified before a conclusion is reached. These labs use known training evidence, not a confirmed production compromise.

**New to forensics?** Start with the Linux cron lab. It creates synthetic evidence, so you do not need a real incident or a disk image from another computer.

| Guide | What you'll do |
| --- | --- |
| [Linux cron forensic lab](linux-dfir-cron/README.md) | Verify a practice image, recover files with The Sleuth Kit, and build a timeline. |
| [Linux forensics cheat sheet](linux-forensics-cheat-sheet/README.md) | Check Linux logs and file metadata, then verify a working image before opening it in Autopsy. |
| [Windows disk and memory lab](windows-dfir/README.md) | Compare Autopsy and FTK Imager on a practice disk image, then find a known process in a separate RAM capture with Volatility. |
| [WannaCry Windows forensic monitoring](../dynamic-analysis/wannacry/README.md) | Review existing Sysmon and Defender records, monitor harmless activity with Noriben and Procmon, and verify preserved evidence. |
| [RKPRootkit evidence handling](rkprootkit/README.md) | Recover a synthetic note on Kali. Optionally verify an FTK image containing only Windows event logs. | 
| [Patchwork / QuasarRAT](patchwork/README.md) | Preserve and verify Windows and Kali evidence; document recovery and missing records. |
| [WannaCry digital forensics](wannacry/README.md) | Recover evidence from the constructed training image. |

Use verified working copies. Keep original captures and private logs out of GitHub.
