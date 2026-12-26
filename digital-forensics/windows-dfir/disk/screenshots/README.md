# Synthetic disk forensics: evidence screenshots

[Back to the walkthrough](../README.md) · [Incident report](../../../../incident-response/windows-dfir/disk-report.md)

The evidence was a synthetic Ext2 image, not a live disk. The Windows copy matched the recorded SHA-256 before FTK review. Figures keep their original sequence across the separate galleries. Open a figure to see the full-sized image.

**How to read the figures:** Each numbered screenshot shows one step of the disk-forensics exercise. For example, the hash-verification figures show the recorded digital fingerprint comparison, while the note-preview figures show what each tool read. They document a training image, not a real incident.

## Create the Autopsy case and prepare the image

### Figure 3. Autopsy started

Starts Autopsy 2.24 on the Kali VM's loopback address.

<details>
<summary>View Figure 3</summary>

[![Autopsy started](03_autopsy_started.png)](03_autopsy_started.png)

</details>

### Figure 4. Autopsy home

Opens the local Autopsy home page to create a case.

<details>
<summary>View Figure 4</summary>

[![Autopsy home](04_autopsy_home.png)](04_autopsy_home.png)

</details>

### Figure 5. Autopsy new case

Sets the case name and a short description for the practice image.

<details>
<summary>View Figure 5</summary>

[![Autopsy new case](05_autopsy_new_case.png)](05_autopsy_new_case.png)

</details>

### Figure 6. Autopsy host settings

Sets up the case host with UTC and no clock adjustment.

<details>
<summary>View Figure 6</summary>

[![Autopsy host settings](06_autopsy_host_settings.png)](06_autopsy_host_settings.png)

</details>

### Figure 7. Autopsy host created

Confirms the host was created and is ready for image intake.

<details>
<summary>View Figure 7</summary>

[![Autopsy host created](07_autopsy_host_created.png)](07_autopsy_host_created.png)

</details>

### Figure 8. Autopsy add image

Opens the host's Add Image File screen.

<details>
<summary>View Figure 8</summary>

[![Autopsy add image](08_autopsy_add_image.png)](08_autopsy_add_image.png)

</details>

### Figure 9. Synthetic disk created

Creates the 16 MiB Ext2 practice image, records its SHA-256, and removes write permission.

<details>
<summary>View Figure 9</summary>

[![Synthetic disk created](09_synthetic_disk_created.png)](09_synthetic_disk_created.png)

</details>

### Figure 10. Autopsy image import

Adds the raw image as a single partition using a symbolic link.

<details>
<summary>View Figure 10</summary>

[![Autopsy image import](10_autopsy_image_import.png)](10_autopsy_image_import.png)

</details>

### Figure 11. Autopsy Ext2 details

Autopsy identifies Ext2. The exercise checks integrity separately with SHA-256.

<details>
<summary>View Figure 11</summary>

[![Autopsy Ext2 details](11_autopsy_ext2_details.png)](11_autopsy_ext2_details.png)

</details>

### Figure 12. Autopsy import success

Autopsy confirms image `img1` and volume `vol1` were added.

<details>
<summary>View Figure 12</summary>

[![Autopsy import success](12_autopsy_import_success.png)](12_autopsy_import_success.png)

</details>

## Read the disk image and verify the Windows copy

### Figure 13. Autopsy volume details

Shows the raw image format, Ext filesystem and mount point.

<details>
<summary>View Figure 13</summary>

[![Autopsy volume details](13_autopsy_volume_details.png)](13_autopsy_volume_details.png)

</details>

### Figure 14. Autopsy select volume

Selects the imported volume for file analysis.

<details>
<summary>View Figure 14</summary>

[![Autopsy select volume](14_autopsy_select_volume.png)](14_autopsy_select_volume.png)

</details>

### Figure 15. Autopsy note preview

Opens the expected note. The separate `$OrphanFiles` warning did not prevent reading it.

<details>
<summary>View Figure 15</summary>

[![Autopsy note preview](15_autopsy_note_preview.png)](15_autopsy_note_preview.png)

</details>

### Figure 16. Kali checksum verified

The post-review SHA-256 check returns `training.img: OK`.

<details>
<summary>View Figure 16</summary>

[![Kali checksum verified](16_kali_checksum_verified.png)](16_kali_checksum_verified.png)

</details>

### Figure 17. Windows evidence folder

Creates a Windows folder for the practice image and checksum file.

<details>
<summary>View Figure 17</summary>

[![Windows evidence folder](17_windows_evidence_folder.png)](17_windows_evidence_folder.png)

</details>

### Figure 18. SCP transfer

Copies `training.img` and `training.sha256` to the Windows lab over SCP.

<details>
<summary>View Figure 18</summary>

[![SCP transfer](18_scp_transfer.png)](18_scp_transfer.png)

</details>

### Figure 19. Windows checksum match

PowerShell returns `True`: the Windows copy matches the recorded SHA-256.

<details>
<summary>View Figure 19</summary>

[![Windows checksum match](19_windows_checksum_match.png)](19_windows_checksum_match.png)

</details>

## Install and verify FTK Imager

### Figure 20. FTK installer signature

Opens the signed installer properties and identifies the publisher.

<details>
<summary>View Figure 20</summary>

[![FTK installer signature](20_ftk_installer_signature.png)](20_ftk_installer_signature.png)

</details>

### Figure 21. FTK signature valid

Windows reports that the installer's digital signature is valid.

<details>
<summary>View Figure 21</summary>

[![FTK signature valid](21_ftk_signature_valid.png)](21_ftk_signature_valid.png)

</details>

### Figure 22. FTK signature details

Shows technical details for the installer's signature.

<details>
<summary>View Figure 22</summary>

[![FTK signature details](22_ftk_signature_details.png)](22_ftk_signature_details.png)

</details>

### Figure 23. FTK prerequisite

The installer lists CodeMeter Runtime as a prerequisite.

<details>
<summary>View Figure 23</summary>

[![FTK prerequisite](23_ftk_prerequisite.png)](23_ftk_prerequisite.png)

</details>

### Figure 24. FTK setup welcome

Starts the FTK Imager installation wizard.

<details>
<summary>View Figure 24</summary>

[![FTK setup welcome](24_ftk_setup_welcome.png)](24_ftk_setup_welcome.png)

</details>

### Figure 25. FTK license screen

The installer presents the license terms for review.

<details>
<summary>View Figure 25</summary>

[![FTK license screen](25_ftk_license_screen.png)](25_ftk_license_screen.png)

</details>

### Figure 26. FTK optional settings

Shows optional setup checkboxes. Leave unnecessary add-ons and the Defender exclusion unchecked.

<details>
<summary>View Figure 26</summary>

[![FTK optional settings](26_ftk_optional_settings.png)](26_ftk_optional_settings.png)

</details>

### Figure 27. FTK ready to install

The installer is ready to apply the selected settings.

<details>
<summary>View Figure 27</summary>

[![FTK ready to install](27_ftk_ready_to_install.png)](27_ftk_ready_to_install.png)

</details>

### Figure 28. FTK install complete

The wizard reports that FTK Imager installed successfully.

<details>
<summary>View Figure 28</summary>

[![FTK install complete](28_ftk_install_complete.png)](28_ftk_install_complete.png)

</details>

## Open the image in FTK Imager

### Figure 29. FTK add evidence menu

Opens Add Evidence Item to examine an existing image.

<details>
<summary>View Figure 29</summary>

[![FTK add evidence menu](29_ftk_add_evidence_menu.png)](29_ftk_add_evidence_menu.png)

</details>

### Figure 30. FTK image file source

Selects Image File, not Physical Drive, for the synthetic evidence.

<details>
<summary>View Figure 30</summary>

[![FTK image file source](30_ftk_image_file_source.png)](30_ftk_image_file_source.png)

</details>

### Figure 31. FTK browse image

Selects the verified `training.img` copy.

<details>
<summary>View Figure 31</summary>

[![FTK browse image](31_ftk_browse_image.png)](31_ftk_browse_image.png)

</details>

### Figure 32. FTK confirm image

Confirms the image path before adding the file to FTK Imager.

<details>
<summary>View Figure 32</summary>

[![FTK confirm image](32_ftk_confirm_image.png)](32_ftk_confirm_image.png)

</details>

### Figure 33. FTK note preview

FTK Imager recognizes Ext2 and displays the same training note as Autopsy.

<details>
<summary>View Figure 33</summary>

[![FTK note preview](33_ftk_note_preview.png)](33_ftk_note_preview.png)

</details>
