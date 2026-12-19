# Investigation 1: Verify and read a synthetic disk image

[DFIR overview](../README.md) · [Completed disk report](incident-report.md) · [Next: Memory investigation](../memory/README.md)

**Question:** Can two tools read the same known file from a synthetic filesystem image without changing the evidence?

**You need:** An authorized Kali VM (classic Autopsy, `mkfs.ext2`, `sha256sum`), an authorized Windows VM (free FTK Imager and PowerShell), and an approved way to transfer two files between them. Allow about 25 minutes if tools are installed. Only the synthetic image and its checksum are transferred; do not use a physical disk or mount the image.

**Follow the evidence:** Create the image → inspect it in Autopsy → verify the Windows copy → read the same file in FTK Imager → document the finding.

The full-size screenshots show what to verify before moving on. Click any smaller screenshot to open it at full size, or use the [figure index](screenshots/README.md). All 31 disk forensics figures are included.

## Step 1. Create the image on Kali

Run each command separately in the **same terminal**. A quiet return to the shell usually means success. If a command errors, stop before running the next one.

~~~bash
command -v autopsy mkfs.ext2 sha256sum
~~~

Expect a path for each command. If Autopsy is missing, install it from your authorized Kali package source. The Kali package is the classic browser version, not the newer desktop interface.

~~~bash
sudo apt install autopsy e2fsprogs
~~~

Run the install command only if a relevant package is missing. Then check the paths again. The remaining image-building commands do not need `sudo`.

~~~bash
LAB=$(mktemp -d "$HOME/dfir-practice.XXXXXX")
~~~

Creates a fresh private workspace and remembers its path.

~~~bash
cd "$LAB"
~~~

Enters that workspace. Stop if it fails.

~~~bash
mkdir source cases
~~~

Separates the practice input from Autopsy case files.

~~~bash
printf '%s\n' 'DFIR training evidence: review complete.' > source/training-note.txt
~~~

Creates the known file you will find in both tools.

~~~bash
(set -C; : > training.img) && truncate -s 16M training.img
~~~

Creates a blank 16 MiB **regular file** and refuses to replace an existing image.

~~~bash
mkfs.ext2 -q -F -d source training.img
~~~

Formats only that new file as Ext2 and copies the note into it. Never substitute a `/dev/` path.

~~~bash
sha256sum training.img > training.sha256
~~~

Saves the before-analysis checksum.

~~~bash
chmod a-w training.img
~~~

Removes the regular write bits to prevent accidental edits. It is not a hardware write blocker.

~~~bash
realpath training.img
~~~

Copy the printed path for the Autopsy import.

**Setup checkpoint: Figure 9. Create and checksum the image**

[![Figure 9: Create and checksum the image](screenshots/09_synthetic_disk_created.png)](screenshots/09_synthetic_disk_created.png)

Creates the 16 MiB Ext2 practice image, records its SHA-256, and removes write permission.

## Step 2. Read the note in classic Autopsy

~~~bash
autopsy -d "$LAB/cases"
~~~

Open the local URL printed in the terminal, usually `http://localhost:9999/autopsy`, **inside the Kali browser**. Keep the terminal running and don't expose the local service to other machines.

1. Create case `DFIR-Training` and add a lab host label such as `LAB-LINUX-01`. Use UTC and leave timeskew at zero unless you measured an offset.
2. Choose **Add Image File**. Paste the absolute path from Step 1. Select **Partition** (one filesystem) and **Symlink** (reference the existing file, do not move it).
3. Click **Next**. Keep the detected Ext2 type (`ext` in classic Autopsy) and its suggested mount-point label. Skip the optional MD5 check; you already saved a SHA-256 baseline. Click **Add → OK**.
4. Select the volume and choose **Analyze → File Analysis**. Open `training-note.txt` in the root file list. Expect **DFIR training evidence: review complete.** The `details` link shows image information, not the file list.
5. Press **Ctrl+C** in the Autopsy terminal when done.

**Verification checkpoint: Figure 15. Read the note in Autopsy**

[![Figure 15: Read the note in Autopsy](screenshots/15_autopsy_note_preview.png)](screenshots/15_autopsy_note_preview.png)

Opens the expected note. The separate `$OrphanFiles` warning did not prevent reading it.

**Case setup and image import**

| | | |
| :--- | :--- | :--- |
| <a href="screenshots/03_autopsy_started.png"><img src="screenshots/03_autopsy_started.png" width="240" alt="Figure 3: Start Autopsy"></a><br><strong>Figure 3. Start Autopsy</strong><br>Starts Autopsy 2.24 on the Kali VM's loopback address. | <a href="screenshots/04_autopsy_home.png"><img src="screenshots/04_autopsy_home.png" width="240" alt="Figure 4: Open the local case page"></a><br><strong>Figure 4. Open the local case page</strong><br>Opens the local Autopsy home page to create a case. | <a href="screenshots/05_autopsy_new_case.png"><img src="screenshots/05_autopsy_new_case.png" width="240" alt="Figure 5: Create a training case"></a><br><strong>Figure 5. Create a training case</strong><br>Sets the case name and a short description for the practice image. |
| <a href="screenshots/06_autopsy_host_settings.png"><img src="screenshots/06_autopsy_host_settings.png" width="240" alt="Figure 6: Set the host and time zone"></a><br><strong>Figure 6. Set the host and time zone</strong><br>Sets up the case host with UTC and no clock adjustment. | <a href="screenshots/07_autopsy_host_created.png"><img src="screenshots/07_autopsy_host_created.png" width="240" alt="Figure 7: Verify host creation"></a><br><strong>Figure 7. Verify host creation</strong><br>Confirms the host was created and is ready for image intake. | <a href="screenshots/08_autopsy_add_image.png"><img src="screenshots/08_autopsy_add_image.png" width="240" alt="Figure 8: Open image intake"></a><br><strong>Figure 8. Open image intake</strong><br>Opens the host's Add Image File screen. |
| <a href="screenshots/10_autopsy_image_import.png"><img src="screenshots/10_autopsy_image_import.png" width="240" alt="Figure 10: Import the image as a partition"></a><br><strong>Figure 10. Import the image as a partition</strong><br>Adds the raw image as a single partition using a symbolic link. | <a href="screenshots/11_autopsy_ext2_details.png"><img src="screenshots/11_autopsy_ext2_details.png" width="240" alt="Figure 11: Confirm the Ext2 type"></a><br><strong>Figure 11. Confirm the Ext2 type</strong><br>Autopsy identifies Ext2. The exercise checks integrity separately with SHA-256. | <a href="screenshots/12_autopsy_import_success.png"><img src="screenshots/12_autopsy_import_success.png" width="240" alt="Figure 12: Verify the import"></a><br><strong>Figure 12. Verify the import</strong><br>Autopsy confirms image `img1` and volume `vol1` were added. |

**Volume inspection**

| | | |
| :--- | :--- | :--- |
| <a href="screenshots/13_autopsy_volume_details.png"><img src="screenshots/13_autopsy_volume_details.png" width="240" alt="Figure 13: Review volume details"></a><br><strong>Figure 13. Review volume details</strong><br>Shows the raw image format, Ext filesystem and mount point. | <a href="screenshots/14_autopsy_select_volume.png"><img src="screenshots/14_autopsy_select_volume.png" width="240" alt="Figure 14: Select the volume"></a><br><strong>Figure 14. Select the volume</strong><br>Selects the imported volume for file analysis. |  |

~~~bash
sha256sum -c training.sha256
~~~

Run this in the lab directory. Expect `training.img: OK`. If it fails, stop and resolve the mismatch before relying on the analysis. If Autopsy can't find the image, confirm the image exists at the printed absolute path; don't create a duplicate case or substitute a different file. If a warning references an unrelated virtual entry, document it separately and verify whether it actually affects the target file.

**Verification checkpoint: Figure 16. Verify the Kali checksum after review**

[![Figure 16: Verify the Kali checksum after review](screenshots/16_kali_checksum_verified.png)](screenshots/16_kali_checksum_verified.png)

The post-review SHA-256 check returns `training.img: OK`.

## Step 3. Transfer only the image and checksum to Windows

Use your approved lab file transfer. If the Kali VM already runs SSH on the private lab network, you may use SCP from Windows. First, on Kali run:

~~~bash
pwd
~~~

Use this path in place of `KALI_LAB_DIR` below; include the initial `/`. The example assumes the fresh lab directory has no spaces.

~~~bash
ip -4 -br addr
~~~

Use the private VM adapter address, without the subnet suffix. Do not use the VPN interface.

~~~bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
~~~

If Windows asks you to trust this SSH server, compare the displayed ED25519 fingerprint with this known value before accepting. Use an approved transfer method instead if SSH is not configured or the key cannot be validated.

Now run in **Windows PowerShell**, replacing `KALI_USER`, `KALI_IP`, and `KALI_LAB_DIR` in each SCP line:

~~~powershell
$Dest = Join-Path $HOME 'DFIR-Training'
~~~

Sets the destination for this PowerShell session.

~~~powershell
New-Item -ItemType Directory -Path $Dest -Force
~~~

Creates the folder if needed. Keep existing copies in a separate folder if you are repeating the exercise.

~~~powershell
scp 'KALI_USER@KALI_IP:KALI_LAB_DIR/training.img' "$Dest"
~~~

Copies the practice image. If prompted, type your password only into the terminal.

~~~powershell
scp 'KALI_USER@KALI_IP:KALI_LAB_DIR/training.sha256' "$Dest"
~~~

Copies the previously recorded checksum. Stop if either file failed to copy.

~~~powershell
$Expected = ((Get-Content "$Dest\training.sha256" -TotalCount 1) -split '\s+')[0]
~~~

Reads the first field of the checksum file.

~~~powershell
$Actual = (Get-FileHash -Algorithm SHA256 "$Dest\training.img").Hash
~~~

Calculates SHA-256 on the Windows copy.

~~~powershell
$Actual -eq $Expected
~~~

Expect `True`. If `False`, don't rely on the Windows copy; compare the source, destination and transfer path.

**Verification checkpoint: Figure 19. Confirm the Windows checksum matches**

[![Figure 19: Confirm the Windows checksum matches](screenshots/19_windows_checksum_match.png)](screenshots/19_windows_checksum_match.png)

PowerShell returns `True`: the Windows copy matches the recorded SHA-256.

**Transfer setup**

| | | |
| :--- | :--- | :--- |
| <a href="screenshots/17_windows_evidence_folder.png"><img src="screenshots/17_windows_evidence_folder.png" width="240" alt="Figure 17: Create the Windows evidence folder"></a><br><strong>Figure 17. Create the Windows evidence folder</strong><br>Creates a Windows folder for the practice image and checksum file. | <a href="screenshots/18_scp_transfer.png"><img src="screenshots/18_scp_transfer.png" width="240" alt="Figure 18: Transfer the image and checksum"></a><br><strong>Figure 18. Transfer the image and checksum</strong><br>Copies `training.img` and `training.sha256` to the Windows lab over SCP. |  |

## Step 4. Read the same note in FTK Imager

If you need the free Windows edition, get it from [Exterro](https://www.exterro.com/digital-forensics-software/ftk-imager). Extract the download first, then check the **installer's** digital signature, not the ZIP's. For this exercise, skip optional Apple device and Bonjour components and leave Defender exclusions unchecked. Do not disable endpoint protection.

**Installer setup and signature verification**

| | | |
| :--- | :--- | :--- |
| <a href="screenshots/20_ftk_installer_signature.png"><img src="screenshots/20_ftk_installer_signature.png" width="240" alt="Figure 20: Find the installer signature"></a><br><strong>Figure 20. Find the installer signature</strong><br>Opens the signed installer properties and identifies the publisher. | <a href="screenshots/21_ftk_signature_valid.png"><img src="screenshots/21_ftk_signature_valid.png" width="240" alt="Figure 21: Verify the signature"></a><br><strong>Figure 21. Verify the signature</strong><br>Windows reports that the installer's digital signature is valid. | <a href="screenshots/22_ftk_signature_details.png"><img src="screenshots/22_ftk_signature_details.png" width="240" alt="Figure 22: Review signature details"></a><br><strong>Figure 22. Review signature details</strong><br>Shows technical details for the installer's signature. |
| <a href="screenshots/23_ftk_prerequisite.png"><img src="screenshots/23_ftk_prerequisite.png" width="240" alt="Figure 23: Review the required runtime"></a><br><strong>Figure 23. Review the required runtime</strong><br>The installer lists CodeMeter Runtime as a prerequisite. | <a href="screenshots/24_ftk_setup_welcome.png"><img src="screenshots/24_ftk_setup_welcome.png" width="240" alt="Figure 24: Start the installer"></a><br><strong>Figure 24. Start the installer</strong><br>Starts the FTK Imager installation wizard. | <a href="screenshots/25_ftk_license_screen.png"><img src="screenshots/25_ftk_license_screen.png" width="240" alt="Figure 25: Review the license terms"></a><br><strong>Figure 25. Review the license terms</strong><br>The installer presents the license terms for review. |
| <a href="screenshots/26_ftk_optional_settings.png"><img src="screenshots/26_ftk_optional_settings.png" width="240" alt="Figure 26: Review optional settings"></a><br><strong>Figure 26. Review optional settings</strong><br>Shows optional setup checkboxes. Leave unnecessary add-ons and the Defender exclusion unchecked. | <a href="screenshots/27_ftk_ready_to_install.png"><img src="screenshots/27_ftk_ready_to_install.png" width="240" alt="Figure 27: Review installation choices"></a><br><strong>Figure 27. Review installation choices</strong><br>The installer is ready to apply the selected settings. | <a href="screenshots/28_ftk_install_complete.png"><img src="screenshots/28_ftk_install_complete.png" width="240" alt="Figure 28: Confirm installation completed"></a><br><strong>Figure 28. Confirm installation completed</strong><br>The wizard reports that FTK Imager installed successfully. |

1. Choose **File → Add Evidence Item → Image File** and open `training.img` from the Windows folder. Do not choose **Create Disk Image** or **Image Mounting**.
2. Expand `training.img` in the **Evidence Tree**, then expand the Ext2 volume and select its root.
3. Select `training-note.txt` in **File List**. If the preview is hex, switch to **Text**. Expect the same sentence you read in Autopsy.
4. Optional integrity checkpoint: rerun `Get-FileHash` and compare with `$Expected` after closing the evidence item.

**Verification checkpoint: Figure 33. Read the same note in FTK Imager**

[![Figure 33: Read the same note in FTK Imager](screenshots/33_ftk_note_preview.png)](screenshots/33_ftk_note_preview.png)

FTK Imager recognizes Ext2 and displays the same training note as Autopsy.

**Open the evidence copy**

| | | |
| :--- | :--- | :--- |
| <a href="screenshots/29_ftk_add_evidence_menu.png"><img src="screenshots/29_ftk_add_evidence_menu.png" width="240" alt="Figure 29: Choose Add Evidence Item"></a><br><strong>Figure 29. Choose Add Evidence Item</strong><br>Opens Add Evidence Item to examine an existing image. | <a href="screenshots/30_ftk_image_file_source.png"><img src="screenshots/30_ftk_image_file_source.png" width="240" alt="Figure 30: Select Image File"></a><br><strong>Figure 30. Select Image File</strong><br>Selects Image File, not Physical Drive, for the synthetic evidence. | <a href="screenshots/31_ftk_browse_image.png"><img src="screenshots/31_ftk_browse_image.png" width="240" alt="Figure 31: Choose the verified copy"></a><br><strong>Figure 31. Choose the verified copy</strong><br>Selects the verified `training.img` copy. |
| <a href="screenshots/32_ftk_confirm_image.png"><img src="screenshots/32_ftk_confirm_image.png" width="240" alt="Figure 32: Confirm the file path"></a><br><strong>Figure 32. Confirm the file path</strong><br>Confirms the image path before adding the file to FTK Imager. |  |  |

## Step 5. Write the disk finding

Record **question, evidence IDs, filenames, tools/versions, checksum comparison, file path and content, limits, and next action**. Keep absolute user paths, private values, and raw evidence out of public reports. Passing this lab demonstrates two tools can read a known file from matching copies, not that a real computer was acquired or cleared. [Read the completed disk report](incident-report.md).

**References:** [Kali Autopsy package](https://www.kali.org/tools/autopsy/) · [Exterro FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager) · [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)
