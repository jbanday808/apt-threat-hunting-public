# Disk forensics lab: Verify a practice disk image

[DFIR overview](../README.md) · [Completed incident report](../../../incident-response/windows-dfir/disk-report.md) · [Figure index](screenshots/README.md) · [Next: Memory forensics](../memory/README.md)

## Case overview

**What is a forensic image?** A forensic image is a file representing the contents and organization of a storage device or volume. For example, an analyst can examine a copy of a USB drive instead of repeatedly accessing the original device. The practice image in this guide was deliberately created for training.

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file. For example, an analyst can compare a file's fingerprint before and after examining it. Matching fingerprints provide strong evidence that its contents have not changed.

- **Goal:** Verify a synthetic disk image and confirm that two tools display the same training note.
- **Setup:** Kali and Windows lab VMs, classic Autopsy, FTK Imager, PowerShell, and a practice Ext2 image.
- **What you did:** [Create the image in Step 1](#step-1-create-the-image-on-kali), then verify it before opening it in the second tool.
- **What you found:** Both tools showed the same note. The Windows copy matched before FTK review. [Incident report](../../../incident-response/windows-dfir/disk-report.md)
- **What you’d do differently:** Record a post-review Windows checksum as well; it was not recorded in the worked example.

**Goal:** Create a practice disk image, verify it with SHA-256, and read the same note in Autopsy and FTK Imager. SHA-256 gives you a checksum to compare. A match tells you the file’s bytes did not change.

**Before you start:** Use authorized Kali and Windows lab VMs. You need classic Autopsy and Ext2 tools on Kali, FTK Imager and PowerShell on Windows, and an approved way to transfer files. The [official FTK Imager download form](https://go.exterro.com/l/43312/2023-05-03/fc4b78) asks for a **business email**; a personal address was not accepted in this lab. Use a business address you’re authorized to use.

> **Practice files only.** A disk image is a file that represents a disk or volume. Work only with `training.img`. Do not use a physical disk, a `/dev/` path, or an image from a real computer.

## Tools and software used

| Tool | What it does | How it was used in the investigation |
|---|---|---|
| Kali / Ext2 tools | Create a training filesystem image. | Created a synthetic disk image containing one known text note. |
| Autopsy | Visually examines storage images. | Displayed the training note from the Kali copy. |
| SHA-256 / PowerShell | Calculate and compare digital fingerprints. | Verified the original image after Autopsy and the Windows copy before FTK. |
| SCP | Copies files through an authorized encrypted connection. | Transferred only the practice image and checksum to Windows. |
| FTK Imager | Examines stored forensic evidence. | Displayed the same training note on Windows. |

## Step 1. Create the image on Kali

**Where:** Kali terminal. Run one line at a time in the same terminal. Stop if a command fails.

~~~bash
command -v autopsy mkfs.ext2 sha256sum
~~~

**What it does:** Checks whether the imaging, checksum, and Autopsy tools are installed.

Expect three paths. If Autopsy or `mkfs.ext2` is missing, install the tools from Kali’s package manager and repeat the check:

~~~bash
sudo apt install autopsy e2fsprogs
~~~

**What it does:** Installs Autopsy and the Linux filesystem tools needed for the exercise.

Create the lab folder and training note. Then build the 16 MiB Ext2 image, save its checksum, and remove regular write permission to prevent accidental edits.

~~~bash
LAB=$(mktemp -d "$HOME/dfir-practice.XXXXXX")
cd "$LAB"
mkdir source cases
printf '%s\n' 'DFIR training evidence: review complete.' > source/training-note.txt
(set -C; : > training.img) && truncate -s 16M training.img
mkfs.ext2 -q -F -d source training.img
sha256sum training.img > training.sha256
chmod a-w training.img
realpath training.img
~~~

**What it does:** Creates a fresh case, writes the known note into a small Ext2 image, saves its checksum, removes write permissions, and prints its full path.

**Check:** The last line prints a path ending in `/training.img`. Copy that full path for Step 2. Keep `training.sha256` with the image.

<details>
<summary>Step 1 screenshot · Figure 9</summary>

**Figure 9.** Creates the 16 MiB Ext2 practice image, records its SHA-256, and removes write permission.

[![Figure 9: synthetic disk created](screenshots/09_synthetic_disk_created.png)](screenshots/09_synthetic_disk_created.png)

</details>

## Step 2. Read the note in classic Autopsy

**What is Autopsy?** Autopsy is a forensic tool that helps an analyst view files and their information inside a storage image. For example, it can display a saved document and its recorded file details without opening the original drive directly.

**Where:** Same Kali terminal, then the Kali browser.

~~~bash
autopsy -d "$LAB/cases"
~~~

**What it does:** Starts Autopsy and points it at the lab’s case folder.

1. Open the address printed in the terminal, usually `http://localhost:9999/autopsy`, in the **Kali browser**. Leave the terminal running.
2. Choose **New Case**. Name it **DFIR-Training**, then add a host such as **LAB-LINUX-01**. Set **UTC** and leave timeskew at **0**.
3. Choose **Add Image File** and paste the full path from Step 1. Select **Partition** and **Symlink**, then click **Next**. Keep the detected **Ext2** type and leave the optional MD5 check off; you already saved SHA-256. Choose **Add → OK**.
4. Select the volume, choose **Analyze → File Analysis**, and open **training-note.txt** in the root file list. Look for **“DFIR training evidence: review complete.”**
5. Stop Autopsy with **Ctrl+C** in its terminal. In the same lab folder, verify the image:

~~~bash
sha256sum -c training.sha256
~~~

**What it does:** Checks the image against its recorded checksum after the Kali review.

**Check:** Expect `training.img: OK`. If Autopsy can’t find the image, double-check the full path from Step 1. If the checksum fails, stop; do not transfer or rely on the image.

**Figure 15.** Opens the expected note. The separate `$OrphanFiles` warning did not prevent reading it.

[![Figure 15: autopsy note preview](screenshots/15_autopsy_note_preview.png)](screenshots/15_autopsy_note_preview.png)

<details>
<summary>Step 2 screenshots · Figures 3–8, 10–14, and 16</summary>

**Figure 3.** Starts Autopsy 2.24 on the Kali VM's loopback address.

[![Figure 3: autopsy started](screenshots/03_autopsy_started.png)](screenshots/03_autopsy_started.png)

**Figure 4.** Opens the local Autopsy home page to create a case.

[![Figure 4: autopsy home](screenshots/04_autopsy_home.png)](screenshots/04_autopsy_home.png)

**Figure 5.** Sets the case name and a short description for the practice image.

[![Figure 5: autopsy new case](screenshots/05_autopsy_new_case.png)](screenshots/05_autopsy_new_case.png)

**Figure 6.** Sets up the case host with UTC and no clock adjustment.

[![Figure 6: autopsy host settings](screenshots/06_autopsy_host_settings.png)](screenshots/06_autopsy_host_settings.png)

**Figure 7.** Confirms the host was created and is ready for image intake.

[![Figure 7: autopsy host created](screenshots/07_autopsy_host_created.png)](screenshots/07_autopsy_host_created.png)

**Figure 8.** Opens the host's Add Image File screen.

[![Figure 8: autopsy add image](screenshots/08_autopsy_add_image.png)](screenshots/08_autopsy_add_image.png)

**Figure 10.** Adds the raw image as a single partition using a symbolic link.

[![Figure 10: autopsy image import](screenshots/10_autopsy_image_import.png)](screenshots/10_autopsy_image_import.png)

**Figure 11.** Autopsy identifies Ext2. The exercise checks integrity separately with SHA-256.

[![Figure 11: autopsy ext2 details](screenshots/11_autopsy_ext2_details.png)](screenshots/11_autopsy_ext2_details.png)

**Figure 12.** Autopsy confirms image `img1` and volume `vol1` were added.

[![Figure 12: autopsy import success](screenshots/12_autopsy_import_success.png)](screenshots/12_autopsy_import_success.png)

**Figure 13.** Shows the raw image format, Ext filesystem and mount point.

[![Figure 13: autopsy volume details](screenshots/13_autopsy_volume_details.png)](screenshots/13_autopsy_volume_details.png)

**Figure 14.** Selects the imported volume for file analysis.

[![Figure 14: autopsy select volume](screenshots/14_autopsy_select_volume.png)](screenshots/14_autopsy_select_volume.png)

**Figure 16.** The post-review SHA-256 check returns `training.img: OK`.

[![Figure 16: kali checksum verified](screenshots/16_kali_checksum_verified.png)](screenshots/16_kali_checksum_verified.png)

</details>

## Step 3. Copy the files to Windows and check SHA-256

**What is evidence verification?** Evidence verification checks that a working copy matches its recorded source. For example, a matching SHA-256 fingerprint after copying a training image to Windows provides strong evidence the copied contents are unchanged.

**Where:** Windows PowerShell. Create a destination folder, then use an approved transfer method to put both **training.img** and **training.sha256** in it.

~~~powershell
$Dest = Join-Path $HOME 'DFIR-Training'
New-Item -ItemType Directory -Path $Dest -Force
~~~

**What it does:** Sets and creates the destination folder on the Windows VM.

<details>
<summary>Optional: Copy the two files with SCP</summary>

Use this only if SSH is already enabled on the private lab network. On Kali:

~~~bash
pwd
ip -4 -br addr
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
~~~

**What it does:** Shows Kali’s working directory, IPv4 address, and SSH host-key fingerprint for verifying the transfer.

Use the lab folder shown by `pwd` and the IP of the private VM adapter, without the subnet suffix. Do not use a VPN address. If Windows asks whether to trust the server, compare its ED25519 fingerprint with the Kali result before accepting. If they don’t match, stop and use a different approved transfer method.

In Windows PowerShell, replace `KALI_USER`, `KALI_IP`, and `KALI_LAB_DIR` in both lines. The Kali folder path starts with `/`.

~~~powershell
scp 'KALI_USER@KALI_IP:KALI_LAB_DIR/training.img' "$Dest"
scp 'KALI_USER@KALI_IP:KALI_LAB_DIR/training.sha256' "$Dest"
~~~

**What it does:** Copies the training image and checksum manifest from Kali to the Windows destination.

</details>

In the same Windows PowerShell session, read the recorded checksum, calculate the checksum of the Windows copy, and compare them:

~~~powershell
$Expected = ((Get-Content "$Dest\training.sha256" -TotalCount 1) -split '\s+')[0]
$Actual = (Get-FileHash -Algorithm SHA256 "$Dest\training.img").Hash
$Actual -eq $Expected
~~~

**What it does:** Reads the expected checksum, calculates the Windows copy’s checksum, and returns `True` only if they match.

**Check:** Expect `True`. If you get `False` or a file-not-found error, confirm both files came from the same Kali run and are in `$Dest`. Do not open the Windows image in FTK until the check passes.

**Figure 19.** PowerShell returns `True`: the Windows copy matches the recorded SHA-256.

[![Figure 19: windows checksum match](screenshots/19_windows_checksum_match.png)](screenshots/19_windows_checksum_match.png)

<details>
<summary>Step 3 screenshots · Figures 17–18</summary>

**Figure 17.** Creates a Windows folder for the practice image and checksum file.

[![Figure 17: windows evidence folder](screenshots/17_windows_evidence_folder.png)](screenshots/17_windows_evidence_folder.png)

**Figure 18.** Copies `training.img` and `training.sha256` to the Windows lab over SCP.

[![Figure 18: scp transfer](screenshots/18_scp_transfer.png)](screenshots/18_scp_transfer.png)

</details>

## Step 4. Read the same note in FTK Imager

**What is FTK Imager?** FTK Imager is a forensic tool used to collect and examine digital evidence. For example, an analyst can open a verified disk image and read a document inside it. The tool also supports evidence capture; only the type of acquisition performed in this lab is claimed.

**Where:** Windows lab VM. If you still need to install FTK Imager, verify the Exterro installer’s digital signature before running it. Skip optional Apple and Bonjour components and leave the Defender exclusion unchecked.

1. In FTK Imager, choose **File → Add Evidence Item → Image File**. Select the verified **training.img**. Do not choose **Physical Drive** or **Image Mounting**.
2. Expand **training.img → Ext2 volume → root**. Select **training-note.txt**. If the preview shows hex, switch to **Text**.
3. Confirm the note reads **“DFIR training evidence: review complete.”**

**Check:** Both tools should show the same filename and sentence. If they don’t, verify you opened the Windows image that passed Step 3.

**Figure 33.** FTK Imager recognizes Ext2 and displays the same training note as Autopsy.

[![Figure 33: ftk note preview](screenshots/33_ftk_note_preview.png)](screenshots/33_ftk_note_preview.png)

<details>
<summary>Step 4 screenshots: Installer and signature · Figures 20–28</summary>

**Figure 20.** Opens the signed installer properties and identifies the publisher.

[![Figure 20: ftk installer signature](screenshots/20_ftk_installer_signature.png)](screenshots/20_ftk_installer_signature.png)

**Figure 21.** Windows reports that the installer's digital signature is valid.

[![Figure 21: ftk signature valid](screenshots/21_ftk_signature_valid.png)](screenshots/21_ftk_signature_valid.png)

**Figure 22.** Shows technical details for the installer's signature.

[![Figure 22: ftk signature details](screenshots/22_ftk_signature_details.png)](screenshots/22_ftk_signature_details.png)

**Figure 23.** The installer lists CodeMeter Runtime as a prerequisite.

[![Figure 23: ftk prerequisite](screenshots/23_ftk_prerequisite.png)](screenshots/23_ftk_prerequisite.png)

**Figure 24.** Starts the FTK Imager installation wizard.

[![Figure 24: ftk setup welcome](screenshots/24_ftk_setup_welcome.png)](screenshots/24_ftk_setup_welcome.png)

**Figure 25.** The installer presents the license terms for review.

[![Figure 25: ftk license screen](screenshots/25_ftk_license_screen.png)](screenshots/25_ftk_license_screen.png)

**Figure 26.** Shows optional setup checkboxes. Leave unnecessary add-ons and the Defender exclusion unchecked.

[![Figure 26: ftk optional settings](screenshots/26_ftk_optional_settings.png)](screenshots/26_ftk_optional_settings.png)

**Figure 27.** The installer is ready to apply the selected settings.

[![Figure 27: ftk ready to install](screenshots/27_ftk_ready_to_install.png)](screenshots/27_ftk_ready_to_install.png)

**Figure 28.** The wizard reports that FTK Imager installed successfully.

[![Figure 28: ftk install complete](screenshots/28_ftk_install_complete.png)](screenshots/28_ftk_install_complete.png)

</details>

<details>
<summary>Step 4 screenshots: Open the verified copy · Figures 29–32</summary>

**Figure 29.** Opens Add Evidence Item to examine an existing image.

[![Figure 29: ftk add evidence menu](screenshots/29_ftk_add_evidence_menu.png)](screenshots/29_ftk_add_evidence_menu.png)

**Figure 30.** Selects Image File, not Physical Drive, for the synthetic evidence.

[![Figure 30: ftk image file source](screenshots/30_ftk_image_file_source.png)](screenshots/30_ftk_image_file_source.png)

**Figure 31.** Selects the verified `training.img` copy.

[![Figure 31: ftk browse image](screenshots/31_ftk_browse_image.png)](screenshots/31_ftk_browse_image.png)

**Figure 32.** Confirms the image path before adding the file to FTK Imager.

[![Figure 32: ftk confirm image](screenshots/32_ftk_confirm_image.png)](screenshots/32_ftk_confirm_image.png)

</details>

## Step 5. Record your finding

Record the filenames, tools and versions, UTC time, checksum results, note text, and any checks you did not run. Keep raw evidence and private paths out of public reports.

**Example:** “Autopsy and FTK Imager displayed the same training note. The Kali image passed its post-review checksum check, and the Windows copy matched before FTK review. A Windows post-review checksum was not recorded. No live system or compromise was investigated.”

## Troubleshooting and verification

### Errors observed in the lab

| What you see | Fix | Verify |
| --- | --- | --- |
| Autopsy says **Image file not found**. | In Kali, return to the Step 1 lab folder and run `ls -lh -- training.img training.sha256`. If the image is missing, finish Step 1 in a fresh lab folder. If it exists, run `realpath training.img` and paste the full path into **Add Image File**. | Both files are present and Autopsy shows an Ext2 volume you can select. |
| Autopsy shows a **$OrphanFiles** warning. | Note the warning, then open the root file list and check `training-note.txt` separately. Do not dismiss a warning that affects the target file. | The expected note is readable and `sha256sum -c training.sha256` returns `training.img: OK`. This does not explain the warning. |
| Exterro’s form won’t accept a personal email. | Use a business email you are authorized to use on the [official download form](https://go.exterro.com/l/43312/2023-05-03/fc4b78). If you don’t have one, complete the Autopsy portion and mark the FTK comparison **not performed**. Avoid unofficial installers. | The official download succeeds, and Windows reports the installer’s digital signature is valid before you run it. |

### Other checks if you get stuck

- **PowerShell says a file is missing or returns `False`:** Run `Get-ChildItem -LiteralPath $Dest` and check that both files are present and from the same Kali run. If needed, transfer both files to a fresh folder. Rerun Step 3 and wait for `True` before opening the image in FTK.
- **FTK shows hex or the wrong file:** Select the verified image, expand the Ext2 root, open `training-note.txt`, and choose **Text**. Check for the same sentence you saw in Autopsy. If it differs, stop and verify the image and file path.

## Summary of findings

| Check | What was found | What it means |
|---|---|---|
| Kali image | SHA-256 matched after Autopsy review. | The image contents were preserved. |
| Windows copy | SHA-256 matched before FTK review. | The transferred copy matched the saved fingerprint. |
| Tool comparison | Autopsy and FTK Imager displayed the same note. | Both tools read the expected file. |
| Limitation | No separate Windows post-review hash was recorded. | Integrity after that specific review was not independently verified. |

**Conclusion:** The synthetic image was examined successfully. No live disk or security incident was investigated.

## Lessons learned

- **Verify before you trust the copy.** Record the original SHA-256, recheck it after the Kali review, then compare the Windows copy before opening it. Record a later check as **not performed** if you did not run it.
- **Separate tool warnings from findings.** The Autopsy warning was separate from the note. Report what you could actually read and verify.
- **Keep the conclusion within the lab’s scope.** Both tools displayed the same known note. That confirms the exercise worked; it does not show that a real computer was acquired or cleared.

[Completed incident report](../../../incident-response/windows-dfir/disk-report.md) · [Kali Autopsy package](https://www.kali.org/tools/autopsy/) · [NIST forensic guidance](https://csrc.nist.gov/pubs/sp/800/86/final)
