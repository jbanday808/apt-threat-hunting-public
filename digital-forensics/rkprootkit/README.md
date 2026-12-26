# RKPRootkit: digital forensics investigation

[Digital Forensics index](../README.md) · [Static analysis and monitoring](../../malware/rkprootkit/README.md) · [Proactive threat hunt](../../threat-hunt/rkprootkit/README.md) · [Command reference](../../malware/rkprootkit/command-reference.md) · [Incident report](../../incident-response/rkprootkit/forensics-report.md) · [Screenshot index](../../malware/rkprootkit/screenshot-plan.md)

## Case overview

**What is digital forensics?** Digital forensics is the process of collecting, protecting and examining evidence from computers to understand what happened. For example, an analyst can examine a saved log or a copy of a disk to identify relevant activity without changing the original.

- **Goal:** Verify a recovered practice note and independently preserve Windows lab logs without including the driver.
- **Setup:** Kali, Autopsy, and The Sleuth Kit for the practice image. Optional Windows 11 lab, PowerShell, FTK Imager, and an evidence drive for log preservation.
- **What you did:** [Start with preparation](#step-1-prepare), then follow the Kali path or add the separate Windows evidence step.
- **What you found:** The recovered note matched its source. The external copy of the Windows log-only image also matched its source checksum. [Incident report](../../incident-response/rkprootkit/forensics-report.md)
- **What you’d do differently:** Keep the two evidence sets separate. If Windows evidence is unavailable, document that portion as not performed.

**Lab role:** Senior Forensic Analyst. **Goal:** Recover a note from a synthetic Kali image, then preserve the actual Windows lab event logs in a separate logical image. Neither image contains the driver or ZIP. CAT 0 training, not a production incident.

## Tools and software used

| Tool | What it does | How it was used in the investigation |
|---|---|---|
| Kali Linux / Ext2 tools | Provide a practice environment and create a filesystem image. | Created the synthetic image containing one known text note. |
| Autopsy / The Sleuth Kit | Examine image contents and recover selected files. | Viewed and independently recovered the note. |
| SHA-256 | Provides digital fingerprints for files. | Verified the source, recovered note, external AD1 and selected logs. |
| PowerShell / Windows event logs | Review and export recorded system activity. | Preserved authorized Windows lab event-log exports. |
| FTK Imager | Packages and examines selected forensic evidence. | Verified the separate Windows log-only AD1 evidence container. |

## Before you start

1. **Kali path:** Use your own lab VM. The guide creates a harmless practice image from scratch; no download, Windows VM or malware file is needed for Steps 3, 5 and 6.
2. **Windows evidence path:** If you also have an authorized Windows 11 lab with Sysmon, open **Windows PowerShell as administrator** and have FTK Imager and an offline evidence drive ready. If you don't have a Windows lab or its logs, do the Kali exercise and label the Windows portion **not performed**.
3. **Know when you’re finished:** The source and recovered note hashes match, and the final baseline reports **OK** for the original image and note. For the optional Windows portion, the AD1 must open from the external drive and match the source SHA-256.

Check Kali’s required programs. Each installed tool prints a path.

~~~bash
command -v autopsy fls icat mkfs.ext2
~~~

**What it does:** Checks whether Kali can find the four tools needed for this exercise.

If a command is absent, see the Kali package pages under References before proceeding.

## Step 1: Prepare

Record the scope, case ID, source, collector, time basis and tools. In this case, the analyst worked with a personal lab VM and a synthetic evidence-handling exercise. Only use authorized evidence; never publish raw event logs, unreviewed screenshots, disk images or malware.

## Step 2: Identify the two evidence sets

**What is an Ext2 image?** An Ext2 image is a storage file organized using a Linux filesystem. For example, a practice image can contain one known text document for recovery testing.

**What is an AD1 file?** An AD1 is a logical forensic evidence container that stores selected files. For example, FTK Imager can package exported Windows logs into an AD1. It is not necessarily a copy of an entire disk or its memory.

- **Synthetic Ext2 image:** one known text note, used to check Autopsy and Sleuth Kit recovery.
- **Windows AD1:** Sysmon, Defender, Code Integrity and System EVTX exports with SHA-256 manifests. Keep the original and post-scan Defender logs separate. An AD1 with these files is not a full disk acquisition.

## Step 3: Preserve and build the practice image on Kali

**What is a forensic image?** A forensic image is a file representing the contents and organization of a storage device or volume. For example, an analyst can examine a copy of a USB drive instead of repeatedly accessing the original device. The practice image in this guide was deliberately created for training.

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file. For example, an analyst can compare a file's fingerprint before and after examining it. Matching fingerprints provide strong evidence that its contents have not changed.

Run each command separately in one Kali terminal. The format command targets a new **regular file**, never a live disk or /dev path.

~~~bash
umask 077
~~~

**What it does:** Makes new lab files private by default in this terminal.

~~~bash
LAB=$(mktemp -d "$HOME/rkp-dfir.XXXXXX")
~~~

**What it does:** Creates a fresh lab folder and saves its path as `$LAB`.

~~~bash
mkdir -- "$LAB/source" "$LAB/cases"
~~~

**What it does:** Creates one folder for the training note and another for the Autopsy case.

~~~bash
printf '%s\n' 'Synthetic DFIR training note. The sample was not executed.' > "$LAB/source/static-findings.txt"
~~~

**What it does:** Writes a harmless text note that you can recover later to verify the workflow.

**Figure 11.** The synthetic note records separate archive and driver checksums.

![The synthetic note records separate archive and driver checksums.](screenshots/11_synthetic_note_created.png)

~~~bash
IMAGE="$LAB/rkp-evidence.img"
~~~

**What it does:** Sets the path of the practice image. This line does not create the file.

~~~bash
truncate -s 16M -- "$IMAGE"
~~~

**What it does:** Creates a 16 MiB practice image file. Run it only with the new lab path, since it can resize an existing file.

~~~bash
mkfs.ext2 -F -d "$LAB/source" "$IMAGE"
~~~

**What it does:** Formats the practice image file as Ext2 and puts the training note inside it. Do not point it at a physical disk.

**Figure 12.** A regular-file Ext2 practice image contains the text note.

![A regular-file Ext2 practice image contains the text note.](screenshots/12_synthetic_ext2_created.png)

~~~bash
sha256sum -- "$IMAGE" "$LAB/source/static-findings.txt" > "$LAB/baseline.sha256"
~~~

**What it does:** Records the image and note checksums in a baseline file for later comparison.

~~~bash
sha256sum -c "$LAB/baseline.sha256"
~~~

**What it does:** Checks that the image and note still match their recorded SHA-256 values.

**Expected:** Both inputs report **OK**. Keep the image in place while Autopsy references it.

**Figure 13.** The practice image and source note passed their starting SHA-256 checks.

![The practice image and source note passed their starting SHA-256 checks.](screenshots/13_baseline_integrity_ok.png)

## Step 4: Collect Windows logs and create the AD1

**What is FTK Imager?** FTK Imager is a forensic tool used to collect and examine digital evidence. For example, an analyst can open a verified disk image and read a document inside it. The tool also supports evidence capture; only the type of acquisition performed in this lab is claimed.

**What are EVTX files?** EVTX files store Windows event records. For example, a Sysmon EVTX file can contain recorded program starts. Exporting the file preserves the available records, not a complete history of every event on the computer.

Keep the guest isolated if an unremediated sample is present. Open an authorized administrator PowerShell session. If export is denied, verify elevation; never weaken log permissions. If a destination file exists, preserve it and use a fresh folder rather than overwriting evidence.

~~~powershell
$Evidence = Join-Path $HOME ('DFIR-Training\RKPRootkit-Logs-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
~~~

**What it does:** Sets a timestamped path for this Windows log export.

~~~powershell
New-Item -ItemType Directory -Path $Evidence
~~~

**What it does:** Creates the Windows evidence folder at the path stored in `$Evidence`.

~~~powershell
wevtutil epl 'Microsoft-Windows-Sysmon/Operational' "$Evidence\Sysmon.evtx"
~~~

**What it does:** Saves the Sysmon event log as a separate `.evtx` file without clearing the live log.

~~~powershell
wevtutil epl 'Microsoft-Windows-Windows Defender/Operational' "$Evidence\Defender.evtx"
~~~

**What it does:** Saves Defender alerts and remediation history for offline review.

~~~powershell
wevtutil epl 'Microsoft-Windows-CodeIntegrity/Operational' "$Evidence\CodeIntegrity.evtx"
~~~

**What it does:** Saves Windows Code Integrity events so you can review recorded code and driver policy decisions.

~~~powershell
wevtutil epl System "$Evidence\System.evtx"
~~~

**What it does:** Saves the Windows System log, which can include service installation records.

**Figure 30.** Sysmon readback succeeded and all four EVTX files were exported.

![Sysmon readback succeeded and all four EVTX files were exported.](screenshots/30_windows_evtx_exports.png)

~~~powershell
Get-ChildItem -LiteralPath $Evidence -Filter '*.evtx' -File | Get-FileHash -Algorithm SHA256 | Select-Object Hash,Path | Export-Csv -LiteralPath "$Evidence\SHA256.csv" -NoTypeInformation
~~~

**What it does:** Calculates a SHA-256 checksum for each exported log and writes the values and paths to `SHA256.csv`.

**Figure 31.** The exported logs were recorded in a SHA-256 manifest.

![The exported logs were recorded in a SHA-256 manifest.](screenshots/31_windows_log_hash_manifest.png)

Open **FTK Imager → File → Create Disk Image → Contents of a Folder**. Select only the log folder. Set case **RKPRootkit-DFIR** and evidence **001**.

**Figure 34.** FTK captures case and evidence-item metadata for the log-only acquisition.

![FTK captures case and evidence-item metadata for the log-only acquisition.](screenshots/34_ftk_evidence_item_details.png)

Use **rkp-log-evidence** as the filename and choose an output folder separate from the sources.

**Figure 35.** The AD1 output is configured separately from the evidence source.

![The AD1 output is configured separately from the evidence source.](screenshots/35_ftk_ad1_output_settings.png)

Enable **Verify images after they are created**, then click **Start**.

**Figure 36.** Image verification is enabled before FTK begins the acquisition.

![Image verification is enabled before FTK begins the acquisition.](screenshots/36_ftk_verify_option_selected.png)

Wait for FTK to report successful verification. Copy the AD1 and its report to offline evidence storage.

**Figure 38.** FTK reports matching acquisition and verification hash results.

![FTK reports matching acquisition and verification hash results.](screenshots/38_ftk_image_verification_report.png)

~~~powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\path\to\rkp-log-evidence.ad1'
~~~

**What it does:** Calculates the checksum of the original FTK container inside the Windows VM.

~~~powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'D:\path\to\rkp-log-evidence.ad1'
~~~

**What it does:** Calculates the checksum of the offline copy so you can compare it with the original.

Replace both example paths with the actual guest and offline paths. Matching SHA-256 values verify the copy. This is separate from FTK's built-in image verification. Do not revert an isolated guest while the only verified evidence is inside it.

**Figure 37.** The external AD1 returned True in the SHA-256 comparison.

![The external AD1 returned True in the SHA-256 comparison.](screenshots/37_external_ad1_sha256_match.png)

**Figure 39.** The verification report was readable from the external evidence drive.

![The verification report was readable from the external evidence drive.](screenshots/39_external_ftk_report_readback.png)

## Step 5: Examine the practice image in Autopsy

**What is Autopsy?** Autopsy is a forensic tool that helps an analyst view files and their information inside a storage image. For example, it can display a saved document and its recorded file details without opening the original drive directly.

~~~bash
realpath -- "$IMAGE"
~~~

**What it does:** Prints the full image path to enter in Autopsy.

~~~bash
autopsy -d "$LAB/cases"
~~~

**What it does:** Starts the local Autopsy interface and tells it where to store the case.

Leave the server terminal running. The startup banner shows the local address.

**Figure 15.** Autopsy starts its local service for the training case.

![Autopsy starts its local service for the training case.](screenshots/15_autopsy_local_service.png)

In the **same Kali VM**, open the address shown in the startup banner. In this lab it was **http://127.0.0.1:9999/autopsy**. The loopback address works only inside Kali, not from your Windows host. See the [Kali Autopsy documentation](https://www.kali.org/tools/autopsy/).

### If the browser says “Unable to connect”

1. In Kali, check the Autopsy terminal. If the service is not running, run the startup command above again and leave the terminal open.
2. In a second Kali terminal, check whether the lab port is listening:

~~~bash
ss -ltn 'sport = :9999'
~~~

**What it does:** Lists a TCP listener on port 9999. If the banner shows a different port, use that port instead. If there is no listener, read the startup error in the first terminal before trying the browser again. If a listener appears, reopen the banner address in Kali’s browser.

**Figure 14.** The local Autopsy browser could not connect before the service was available.

![The local Autopsy browser could not connect before the service was available.](screenshots/14_autopsy_connection_error.png)

**Figure 16.** A listener check confirms the local Autopsy port.

![A listener check confirms the local Autopsy port.](screenshots/16_autopsy_loopback_listener.png)

Once the home screen opens, select **New Case** and enter a lab case name.

**Figure 17.** The Autopsy case home opens in the local browser.

![The Autopsy case home opens in the local browser.](screenshots/17_autopsy_case_home.png)

**Figure 18.** The synthetic training case was created.

![The synthetic training case was created.](screenshots/18_autopsy_training_case.png)

Add a lab host, then select **Add Image**. Use the full image path. Choose **Partition** for this standalone Ext2 filesystem and **Symlink** to leave it in place.

**Figure 19.** The lab host entry was created before attaching evidence.

![The lab host entry was created before attaching evidence.](screenshots/19_autopsy_case_host.png)

**Figure 20.** The standalone Ext2 image was attached as a partition using a symbolic link.

![The standalone Ext2 image was attached as a partition using a symbolic link.](screenshots/20_autopsy_add_partition.png)

Select the existing Ext2 volume and click **Analyze → File Analysis**. Open **static-findings.txt** and confirm you can read the note.

**Figure 21.** The existing Ext2 volume is selected for analysis.

![The existing Ext2 volume is selected for analysis.](screenshots/21_autopsy_select_ext_volume.png)

**Figure 22.** Autopsy displays the known note despite a separate orphan-files warning.

![Autopsy displays the known note despite a separate orphan-files warning.](screenshots/22_autopsy_read_static_findings.png)

If the image already exists in the case, analyze the existing volume instead of deleting or importing it again. A warning on **$OrphanFiles** is separate from whether the target note is readable.

## Step 6: Independently recover and verify

**What is The Sleuth Kit?** The Sleuth Kit is a collection of forensic tools used to examine storage images. For example, an analyst can list files inside an image and extract a copy of a specific file for review. It helps verify findings without modifying the original image.

**What is an inode?** An inode is a numbered record Linux uses to identify a file. For example, the training note appeared at inode 12 in this image. Another image may assign a different number.

Stop Autopsy with **Ctrl+C**. Use [The Sleuth Kit](https://www.kali.org/tools/sleuthkit/) to find the note's inode, the filesystem record number.

~~~bash
fls -r -p "$IMAGE"
~~~

**What it does:** Lists the files in the practice image and shows the number Sleuth Kit uses to identify each file.

**Figure 23.** Sleuth Kit finds the known note at inode 12.

![Sleuth Kit finds the known note at inode 12.](screenshots/23_fls_identify_findings_inode.png)

~~~bash
INODE=12
~~~

**What it does:** Saves the note’s file identifier for the extraction command. Use the number from your own listing.

Use the actual inode displayed; 12 was the result in this lab.

~~~bash
icat "$IMAGE" "$INODE" > "$LAB/recovered-static-findings.txt"
~~~

**What it does:** Reads the note from the image and saves a separate copy without mounting the image.

~~~bash
sha256sum -- "$LAB/source/static-findings.txt" "$LAB/recovered-static-findings.txt"
~~~

**What it does:** Prints checksums for the original note and recovered copy so you can check that their contents match.

~~~bash
sha256sum -c "$LAB/baseline.sha256"
~~~

**What it does:** Rechecks the original note and image after the review to confirm they still match the baseline.

The note hashes should match and both original files should still show **OK**.

**Figure 24.** Recovered and original note hashes match; both baseline objects still pass.

![Recovered and original note hashes match; both baseline objects still pass.](screenshots/24_icat_verify_recovered_note.png)

For Windows review, reopen the external AD1 via **Add Evidence Item → Image File**, expand the log folder and use **File → Export Files** for the EVTX and manifest. Compare each exported checksum by **filename**, not the old guest path stored in the CSV. See the [FTK Imager export guide](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=94).

**Figure 41.** The AD1 displays exported event logs and checksum manifests, not the driver.

![The AD1 displays exported event logs and checksum manifests, not the driver.](screenshots/41_ftk_log_only_ad1_contents.png)

## Step 7: Report what you verified

**How to read the results:** What was found describes the available evidence. What it means explains what that evidence supports and what remains uncertain.

- **Kali:** Autopsy displayed the text note. Sleuth Kit recovered inode 12, the note hashes matched, and the image and original note passed the final integrity check.
- **Windows:** FTK Imager 8.3.1.6 verified the log-only AD1. The external evidence-drive copy reopened in FTK and matched the source AD1 SHA-256 (checksum recorded privately). The report was copied and read back. The extracted Sysmon and System EVTX files separately matched their manifest entries.
- **Limit:** The Downloads quarantine applied to one copy. The analyst reported copying but not executing the sample. No driver load was confirmed. Three known Windows sample paths returned absent after the pre-transfer revert; that is not a full clean bill of health.

**Figure 40.** All three known Windows sample paths were absent at the post-revert check.

![All three known Windows sample paths were absent at the post-revert check.](screenshots/40_post_revert_sample_paths.png)

**MITRE ATT&CK:** Evidence collection and verification are analyst actions, not adversary techniques. See the [hunt mapping](../../threat-hunt/rkprootkit/mitre-attack.md) for behavior-based checks.

## DFIR workflow at a glance

| Phase | What to do in this lab | What to record |
| --- | --- | --- |
| 1. Prepare | Get authorization, define the scope, and choose a private evidence destination. | Case ID, owner, and UTC window. |
| 2. Identify | Separate the synthetic Kali image from the exported Windows logs. Identify volatile evidence a live incident might require before a change in system state. | Evidence IDs, sources, and what was not collected. |
| 3. Preserve | Protect originals and document transfers. Coordinate isolation, reboot, or acquisition decisions with the incident lead in a real case. | Handler, UTC time, action, and reason. |
| 4. Collect | Export the Windows logs, record their SHA-256 values, and package only the intended files in the AD1. | Tool versions, filenames, manifest, and acquisition notes. |
| 5. Examine | Verify the AD1 and exported working copies before analysis. Review the Kali practice image without mounting it. | Verification results and warnings. |
| 6. Analyze | Compare the recovered note with its source. Separate file presence, Defender action, and evidence of driver loading. | Matching results and telemetry gaps. |
| 7. Report | Document verified findings, limits, and ownership of follow-up. | [DFIR report](../../incident-response/rkprootkit/forensics-report.md) and evidence locations kept privately. |

This seven-step lab checklist expands the collection, examination, analysis, and reporting workflow in [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final).

## Mitigations

- **Prevent evidence loss:** Verify the external AD1 copy opens and matches its SHA-256 before reverting the disposable VM. If either check fails, stop and preserve the source.
- **Prevent evidence changes:** Keep the original restricted and separate. Work on verified copies, record transfers, and recheck checksums after copying or extraction.
- **Prevent accidental disclosure:** Keep raw EVTX, manifests with private paths, images, and samples out of the public repo. Publish only reviewed summaries and sanitized screenshots.
