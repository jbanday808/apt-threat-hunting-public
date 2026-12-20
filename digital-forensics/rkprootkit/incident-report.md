# TheHive-style incident report: RKPRootkit digital forensics

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a lab label. No production incident was confirmed; no incident severity or threat-actor attribution was assigned.

**Summary:** On **December 20, 2026 HST (December 20 UTC)**, the **Senior Forensic Analyst** recovered a known text note from a synthetic Kali image and independently preserved Windows lab logs in a separate FTK logical evidence image. The recovered note matched the original SHA-256. The external AD1 matched the source checksum and reopened successfully. The case was documented as **CAT 0: Training and Exercises**.

## The 5 Ws

- **Who:** The Senior Forensic Analyst acquired and verified the evidence. No adversary was identified.
- **What:** A synthetic Ext2 image held a known note. A separate AD1 packaged actual Windows event-log exports and checksum manifests.
- **When:** December 20 HST. FTK records the Windows acquisition at **18:39:05–18:39:08 UTC**.
- **Where:** An offline Kali training VM, an authorized Windows 11 lab VM, and a dedicated external evidence drive. Private identifiers are omitted.
- **Why:** Verify that one note could be recovered intact and that usable Windows evidence would survive lab recovery.

## Evidence and limits

**See the figures at the investigation steps:** [Kali image and recovery figures](README.md#step-3-preserve-and-build-the-practice-image-on-kali) · [Windows exports and FTK verification figures](README.md#step-4-collect-windows-logs-and-create-the-ad1)

| Check | Verified finding | What it does not establish |
| --- | --- | --- |
| Synthetic note | Autopsy displayed the note. Sleuth Kit recovered inode 12 with the same SHA-256. | No acquisition of the live Kali disk, and no malware was in the practice image. |
| Original inputs | The synthetic image and source note both passed their final SHA-256 baseline. | Integrity applies to these files, not the whole VM. |
| Windows log package | FTK Imager 8.3.1.6 verified the log-only AD1. The external copy matched the source SHA-256; its verification report was readable on the drive. | Not a physical disk or RAM capture. No driver or ZIP is included. |
| EVTX review copies | Sysmon and System exports individually matched the original checksum manifest. | A verified transfer does not establish historical telemetry coverage. |

**Evidence timeline:** Build and hash the synthetic image → view and recover the note → recheck original inputs → export Windows logs → verify AD1 and external copy → compare selected EVTX review copies with their manifest.

**Disposition:** Evidence-handling exercise closed. **High confidence** in the checked SHA-256 matches. No production incident was investigated.

**Next action:** Retain the original AD1, verification report and checksum manifests privately. Use the verified review copies for follow-up, and use raw event XML as the source for event UTC times.

**Handoff:** “Recovered note matched; source image unchanged. External log-only AD1 verified. No whole-disk or memory acquisition.”

[DFIR walkthrough](README.md) · [Malware analysis report](../../malware/rkprootkit/reports/incident-report.md) · [Proactive hunt report](../../threat-hunt/rkprootkit/incident-report.md)
