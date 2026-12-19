# Disk forensics lab: Verify a synthetic disk image

[DFIR overview](../README.md) · [Completed disk report](incident-report.md) · [Next: Memory investigation](../memory/README.md)

**Question:** Can two tools read the same known file from a synthetic filesystem image without changing the evidence?

**You need:** An authorized Kali VM (classic Autopsy, `mkfs.ext2`, `sha256sum`), an authorized Windows VM (free FTK Imager and PowerShell), and an approved way to transfer two files between them. Allow about 25 minutes if tools are installed. Only the synthetic image and its checksum are transferred; do not use a physical disk or mount the image.

**Lab result:** Autopsy and FTK Imager both displayed the expected text in `training-note.txt`. The Kali SHA-256 still matched after review, and the transferred Windows copy matched before FTK analysis.

**In this guide:** [Create](#step-1-create-the-image-on-kali) · [Examine](#step-2-read-the-note-in-classic-autopsy) · [Transfer and verify](#step-3-transfer-only-the-image-and-checksum-to-windows) · [Cross-check](#step-4-read-the-same-note-in-ftk-imager) · [Report](#step-5-write-the-disk-finding) · [Evidence appendix](#evidence-appendix)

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

[See image creation evidence in the appendix](#image-creation-and-autopsy-import).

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

~~~bash
sha256sum -c training.sha256
~~~

Run this in the lab directory. Expect `training.img: OK`. If it fails, stop and resolve the mismatch before relying on the analysis. If Autopsy can't find the image, confirm the image exists at the printed absolute path; don't create a duplicate case or substitute a different file. If a warning references an unrelated virtual entry, document it separately and verify whether it actually affects the target file.

### Figure 15. Autopsy displays the expected training note

[![Figure 15: Autopsy displays the expected training note](screenshots/15_autopsy_note_preview.png)](screenshots/15_autopsy_note_preview.png)

Opens the expected note. The separate `$OrphanFiles` warning did not prevent reading it.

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

### Figure 19. The Windows copy matches the recorded SHA-256

[![Figure 19: The Windows copy matches the recorded SHA-256](screenshots/19_windows_checksum_match.png)](screenshots/19_windows_checksum_match.png)

PowerShell returns `True`: the Windows copy matches the recorded SHA-256.

## Step 4. Read the same note in FTK Imager

If you need the free Windows edition, get it from [Exterro](https://www.exterro.com/digital-forensics-software/ftk-imager). Extract the download first, then check the **installer's** digital signature, not the ZIP's. For this exercise, skip optional Apple device and Bonjour components and leave Defender exclusions unchecked. Do not disable endpoint protection.

1. Choose **File → Add Evidence Item → Image File** and open `training.img` from the Windows folder. Do not choose **Create Disk Image** or **Image Mounting**.
2. Expand `training.img` in the **Evidence Tree**, then expand the Ext2 volume and select its root.
3. Select `training-note.txt` in **File List**. If the preview is hex, switch to **Text**. Expect the same sentence you read in Autopsy.
4. Optional integrity checkpoint: rerun `Get-FileHash` and compare with `$Expected` after closing the evidence item.

### Figure 33. FTK Imager displays the same training note

[![Figure 33: FTK Imager displays the same training note](screenshots/33_ftk_note_preview.png)](screenshots/33_ftk_note_preview.png)

FTK Imager recognizes Ext2 and displays the same training note as Autopsy.

## Step 5. Write the disk finding

Record **question, evidence IDs, filenames, tools/versions, checksum comparison, file path and content, limits, and next action**. Keep absolute user paths, private values, and raw evidence out of public reports. Passing this lab demonstrates two tools can read a known file from matching copies, not that a real computer was acquired or cleared. [Read the completed disk report](incident-report.md).

## Evidence appendix

Figures 3–33 are listed in capture order. Expand a group to review the setup screenshots and their captions. The three result screenshots are shown in the walkthrough above.

### Autopsy case and host setup

<details>
<summary>Figures 3–8</summary>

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

</details>

### Image creation and Autopsy import

<details>
<summary>Figures 9–14</summary>

**Figure 9.** Creates the 16 MiB Ext2 practice image, records its SHA-256, and removes write permission.

[![Figure 9: synthetic disk created](screenshots/09_synthetic_disk_created.png)](screenshots/09_synthetic_disk_created.png)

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

</details>

### Autopsy result and Kali integrity check

<details>
<summary>Figures 15–16</summary>

**[Figure 15. Autopsy displays the expected training note](#figure-15-autopsy-displays-the-expected-training-note)** · Shown in the walkthrough.

**Figure 16.** The post-review SHA-256 check returns `training.img: OK`.

[![Figure 16: kali checksum verified](screenshots/16_kali_checksum_verified.png)](screenshots/16_kali_checksum_verified.png)

</details>

### Windows transfer and checksum

<details>
<summary>Figures 17–19</summary>

**Figure 17.** Creates a Windows folder for the practice image and checksum file.

[![Figure 17: windows evidence folder](screenshots/17_windows_evidence_folder.png)](screenshots/17_windows_evidence_folder.png)

**Figure 18.** Copies `training.img` and `training.sha256` to the Windows lab over SCP.

[![Figure 18: scp transfer](screenshots/18_scp_transfer.png)](screenshots/18_scp_transfer.png)

**[Figure 19. The Windows copy matches the recorded SHA-256](#figure-19-the-windows-copy-matches-the-recorded-sha-256)** · Shown in the walkthrough.

</details>

### FTK Imager installation

<details>
<summary>Figures 20–28</summary>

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

### FTK Imager examination

<details>
<summary>Figures 29–33</summary>

**Figure 29.** Opens Add Evidence Item to examine an existing image.

[![Figure 29: ftk add evidence menu](screenshots/29_ftk_add_evidence_menu.png)](screenshots/29_ftk_add_evidence_menu.png)

**Figure 30.** Selects Image File, not Physical Drive, for the synthetic evidence.

[![Figure 30: ftk image file source](screenshots/30_ftk_image_file_source.png)](screenshots/30_ftk_image_file_source.png)

**Figure 31.** Selects the verified `training.img` copy.

[![Figure 31: ftk browse image](screenshots/31_ftk_browse_image.png)](screenshots/31_ftk_browse_image.png)

**Figure 32.** Confirms the image path before adding the file to FTK Imager.

[![Figure 32: ftk confirm image](screenshots/32_ftk_confirm_image.png)](screenshots/32_ftk_confirm_image.png)

**[Figure 33. FTK Imager displays the same training note](#figure-33-ftk-imager-displays-the-same-training-note)** · Shown in the walkthrough.

</details>

**References:** [Kali Autopsy package](https://www.kali.org/tools/autopsy/) · [Exterro FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager) · [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)
