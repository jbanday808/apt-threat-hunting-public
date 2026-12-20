# RKPRootkit: digital forensics investigation

[Digital Forensics index](../README.md) · [Static analysis and monitoring](../../malware/rkprootkit/README.md) · [Proactive threat hunt](../../threat-hunt/rkprootkit/README.md) · [Command reference](../../malware/rkprootkit/command-reference.md) · [Incident report](incident-report.md)

**Lab role:** Senior Forensic Analyst. **Goal:** Recover a note from a synthetic Kali image, then preserve the actual Windows lab event logs in a separate logical image. Neither image contains the driver or ZIP. CAT 0 training, not a production incident.

## Step 1: Prepare

Record the scope, case ID, source, collector, time basis and tools. In this case, the analyst worked with a personal lab VM and a synthetic evidence-handling exercise. Only use authorized evidence; never publish raw event logs, unreviewed screenshots, disk images or malware.

## Step 2: Identify the two evidence sets

- **Synthetic Ext2 image:** one known text note, used to check Autopsy and Sleuth Kit recovery.
- **Windows AD1:** Sysmon, Defender, Code Integrity and System EVTX exports with SHA-256 manifests. Keep the original and post-scan Defender logs separate. An AD1 with these files is not a full disk acquisition.

## Step 3: Preserve and build the practice image on Kali

Run each command separately in one Kali terminal. The format command targets a new **regular file**, never a live disk or /dev path.

~~~bash
umask 077
~~~

~~~bash
LAB=$(mktemp -d "$HOME/rkp-dfir.XXXXXX")
~~~

~~~bash
mkdir -- "$LAB/source" "$LAB/cases"
~~~

~~~bash
printf '%s\n' 'Synthetic DFIR training note. The sample was not executed.' > "$LAB/source/static-findings.txt"
~~~

~~~bash
IMAGE="$LAB/rkp-evidence.img"
~~~

~~~bash
truncate -s 16M -- "$IMAGE"
~~~

~~~bash
mkfs.ext2 -F -d "$LAB/source" "$IMAGE"
~~~

~~~bash
sha256sum -- "$IMAGE" "$LAB/source/static-findings.txt" > "$LAB/baseline.sha256"
~~~

~~~bash
sha256sum -c "$LAB/baseline.sha256"
~~~

**Expected:** Both inputs report **OK**. Keep the image in place while Autopsy references it.

## Step 4: Collect Windows logs and create the AD1

Keep the guest isolated if an unremediated sample is present. Open an authorized administrator PowerShell session. If export is denied, verify elevation; never weaken log permissions. If a destination file exists, preserve it and use a fresh folder rather than overwriting evidence.

~~~powershell
$Evidence = Join-Path $HOME ('DFIR-Training\RKPRootkit-Logs-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
~~~

~~~powershell
New-Item -ItemType Directory -Path $Evidence
~~~

~~~powershell
wevtutil epl 'Microsoft-Windows-Sysmon/Operational' "$Evidence\Sysmon.evtx"
~~~

~~~powershell
wevtutil epl 'Microsoft-Windows-Windows Defender/Operational' "$Evidence\Defender.evtx"
~~~

~~~powershell
wevtutil epl 'Microsoft-Windows-CodeIntegrity/Operational' "$Evidence\CodeIntegrity.evtx"
~~~

~~~powershell
wevtutil epl System "$Evidence\System.evtx"
~~~

~~~powershell
Get-ChildItem -LiteralPath $Evidence -Filter '*.evtx' -File | Get-FileHash -Algorithm SHA256 | Select-Object Hash,Path | Export-Csv -LiteralPath "$Evidence\SHA256.csv" -NoTypeInformation
~~~

Open **FTK Imager → File → Create Disk Image → Contents of a Folder**. Select the log folder only, not the malware directory or a physical disk. Set case **RKPRootkit-DFIR**, evidence **001**, and filename **rkp-log-evidence**. Choose a separate destination, turn on **Verify images after they are created**, and save the report with the AD1. Copy the AD1 and report to offline evidence storage.

~~~powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\path\to\rkp-log-evidence.ad1'
~~~

~~~powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'D:\path\to\rkp-log-evidence.ad1'
~~~

Replace both example paths with the actual guest and offline paths. Matching SHA-256 values verify the copy. This is separate from FTK's built-in image verification. Do not revert an isolated guest while the only verified evidence is inside it.

## Step 5: Examine the practice image in Autopsy

~~~bash
realpath -- "$IMAGE"
~~~

~~~bash
autopsy -d "$LAB/cases"
~~~

On Kali, open **http://127.0.0.1:9999/autopsy** and leave the server terminal running. Create a case and lab host, then select **Add Image**. Use the full image path, choose **Partition** for the standalone Ext2 filesystem and **Symlink** to leave the image in place. In **Analyze → File Analysis**, open **static-findings.txt**.

If the image already exists in the case, analyze the existing volume instead of deleting or importing it again. A warning on **$OrphanFiles** is separate from whether the target note is readable.

## Step 6: Independently recover and verify

Stop Autopsy with **Ctrl+C**. Find the note's inode, the filesystem record number.

~~~bash
fls -r -p "$IMAGE"
~~~

~~~bash
INODE=12
~~~

Use the actual inode displayed; 12 was the result in this lab.

~~~bash
icat "$IMAGE" "$INODE" > "$LAB/recovered-static-findings.txt"
~~~

~~~bash
sha256sum -- "$LAB/source/static-findings.txt" "$LAB/recovered-static-findings.txt"
~~~

~~~bash
sha256sum -c "$LAB/baseline.sha256"
~~~

The note hashes should match and both original files should still show **OK**. For Windows review, reopen the external AD1 via **Add Evidence Item → Image File**, expand the log folder and use **File → Export Files** for the EVTX and manifest. Compare each exported checksum by **filename**, not the old guest path stored in the CSV.

## Step 7: Report what you verified

- **Kali:** Autopsy displayed the text note. Sleuth Kit recovered inode 12, the note hashes matched, and the image and original note passed the final integrity check.
- **Windows:** FTK Imager 8.3.1.6 verified the log-only AD1. The external evidence-drive copy reopened in FTK and matched the source AD1 SHA-256 (checksum recorded privately). The report was copied and read back. The extracted Sysmon and System EVTX files separately matched their manifest entries.
- **Limit:** The Downloads quarantine applied to one copy. The analyst reported copying but not executing the sample. No driver load was confirmed. Three known Windows sample paths returned absent after the pre-transfer revert; that is not a full clean bill of health.

## Command overview

### Digital forensics: preserve and recover

| **Command**                                                 | **What it does**                                                                                       |
| ----------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `LAB=… / IMAGE=…`                                           | Set the case folder and image paths for later commands.                                                |
| `mkdir / printf`                                            | Create the case folders and write the known practice note.                                             |
| `truncate -s 16M`                                           | Create a regular 16 MiB practice image file.                                                           |
| `mkfs.ext2 -F -d`                                           | Create an Ext2 filesystem in the new image and include the note. Never target a live device.           |
| `sha256sum … > baseline.sha256 / sha256sum -c`              | Record and recheck checksums for the image and source note.                                            |
| `realpath`                                                  | Print the full image path for Autopsy.                                                                 |
| `autopsy -d`                                                | Start the forensic browser with the chosen case folder.                                                |
| `fls -r -p`                                                 | List files inside the image and show each file’s identifier, or inode.                                 |
| `INODE=… / icat`                                            | Select the observed inode and recover that file’s bytes to a separate copy.                            |
| `sha256sum source recovered`                                | Check whether the recovered note and source note match.                                                |
| `New-Item -ItemType Directory`                              | Create a fresh folder for the Windows exports.                                                         |
| `wevtutil epl`                                              | Save the named Sysmon, Defender, Code Integrity, or System channel as an EVTX file.                    |
| `Get-ChildItem / Get-FileHash / Select-Object / Export-Csv` | List the logs, calculate their SHA-256 values, and write a checksum manifest with filenames and paths. |
| `Get-FileHash on both AD1 paths`                            | Independently verify that the external copy matches the guest AD1.                                     |

**References:** [Kali Autopsy](https://www.kali.org/tools/autopsy/) · [The Sleuth Kit](https://www.kali.org/tools/sleuthkit/) · [FTK Imager export guide](https://d1kpmuwb7gvu1i.cloudfront.net/Imager/8.2/Exterro%20FTK%20Imager%208.2%20-%20User%20Guide%20.pdf#page=94) · [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)
