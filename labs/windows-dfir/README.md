# Digital forensics: disk and memory on a Windows lab VM

## Evidence index

- [Disk forensics: Figures 3–33](#disk-forensics-autopsy-and-ftk-imager)
- [Memory forensics: Figures 34–40](#memory-forensics-ftk-imager-and-volatility-3)
- [Separate HashWhisker hunt: Figures 1–2 and 41–49](#separate-hashwhisker-threat-hunt)

[Repository home](../../README.md) · [Disk exercise](disk/README.md) · [Memory exercise](memory/README.md) · [Separate HashWhisker hunt](../../hunts/hashwhisker/README.md)

**Goal:** Verify a forensic copy, read the same harmless file in two tools, then independently find a known process in a RAM capture. This is training, not a production incident or evidence of HashWhisker.

| Start here | You will verify | Report |
| --- | --- | --- |
| [Disk: Kali Autopsy + Windows FTK Imager](disk/README.md) | A known file is readable from two copies of the same synthetic filesystem image. | [Disk investigation report](disk/incident-report.md) |
| [Memory: FTK Imager + Volatility 3](memory/README.md) | A process you observed live is present in an authorized RAM capture. | [Memory investigation report](memory/incident-report.md) |

## Disk forensics: Autopsy and FTK Imager

[Disk walkthrough](disk/README.md) · [Incident report](disk/incident-report.md) · [Figure index](disk/screenshots/README.md)

**Result:** The Windows copy matched the recorded SHA-256, and both tools displayed the same known note.

**Figure 33.** FTK Imager recognizes Ext2 and displays the same training note as Autopsy.

[![Figure 33: FTK Imager displays the same note](disk/screenshots/33_ftk_note_preview.png)](disk/screenshots/33_ftk_note_preview.png)

<details>
<summary>Kali and Autopsy setup · Figures 3–14</summary>

**Figure 3.** Starts Autopsy 2.24 on the Kali VM's loopback address.

[![Figure 3: autopsy started](disk/screenshots/03_autopsy_started.png)](disk/screenshots/03_autopsy_started.png)

**Figure 4.** Opens the local Autopsy home page to create a case.

[![Figure 4: autopsy home](disk/screenshots/04_autopsy_home.png)](disk/screenshots/04_autopsy_home.png)

**Figure 5.** Sets the case name and a short description for the practice image.

[![Figure 5: autopsy new case](disk/screenshots/05_autopsy_new_case.png)](disk/screenshots/05_autopsy_new_case.png)

**Figure 6.** Sets up the case host with UTC and no clock adjustment.

[![Figure 6: autopsy host settings](disk/screenshots/06_autopsy_host_settings.png)](disk/screenshots/06_autopsy_host_settings.png)

**Figure 7.** Confirms the host was created and is ready for image intake.

[![Figure 7: autopsy host created](disk/screenshots/07_autopsy_host_created.png)](disk/screenshots/07_autopsy_host_created.png)

**Figure 8.** Opens the host's Add Image File screen.

[![Figure 8: autopsy add image](disk/screenshots/08_autopsy_add_image.png)](disk/screenshots/08_autopsy_add_image.png)

**Figure 9.** Creates the 16 MiB Ext2 practice image, records its SHA-256, and removes write permission.

[![Figure 9: synthetic disk created](disk/screenshots/09_synthetic_disk_created.png)](disk/screenshots/09_synthetic_disk_created.png)

**Figure 10.** Adds the raw image as a single partition using a symbolic link.

[![Figure 10: autopsy image import](disk/screenshots/10_autopsy_image_import.png)](disk/screenshots/10_autopsy_image_import.png)

**Figure 11.** Autopsy identifies Ext2. The exercise checks integrity separately with SHA-256.

[![Figure 11: autopsy ext2 details](disk/screenshots/11_autopsy_ext2_details.png)](disk/screenshots/11_autopsy_ext2_details.png)

**Figure 12.** Autopsy confirms image `img1` and volume `vol1` were added.

[![Figure 12: autopsy import success](disk/screenshots/12_autopsy_import_success.png)](disk/screenshots/12_autopsy_import_success.png)

**Figure 13.** Shows the raw image format, Ext filesystem and mount point.

[![Figure 13: autopsy volume details](disk/screenshots/13_autopsy_volume_details.png)](disk/screenshots/13_autopsy_volume_details.png)

**Figure 14.** Selects the imported volume for file analysis.

[![Figure 14: autopsy select volume](disk/screenshots/14_autopsy_select_volume.png)](disk/screenshots/14_autopsy_select_volume.png)

</details>

<details>
<summary>Autopsy finding, integrity checks, and transfer · Figures 15–19</summary>

**Figure 15.** Opens the expected note. The separate `$OrphanFiles` warning did not prevent reading it.

[![Figure 15: Autopsy displays the training note](disk/screenshots/15_autopsy_note_preview.png)](disk/screenshots/15_autopsy_note_preview.png)

**Figure 16.** The post-review SHA-256 check returns `training.img: OK`.

[![Figure 16: kali checksum verified](disk/screenshots/16_kali_checksum_verified.png)](disk/screenshots/16_kali_checksum_verified.png)

**Figure 17.** Creates a Windows folder for the practice image and checksum file.

[![Figure 17: windows evidence folder](disk/screenshots/17_windows_evidence_folder.png)](disk/screenshots/17_windows_evidence_folder.png)

**Figure 18.** Copies `training.img` and `training.sha256` to the Windows lab over SCP.

[![Figure 18: scp transfer](disk/screenshots/18_scp_transfer.png)](disk/screenshots/18_scp_transfer.png)

**Figure 19.** PowerShell returns `True`: the Windows copy matches the recorded SHA-256.

[![Figure 19: PowerShell verifies the Windows copy](disk/screenshots/19_windows_checksum_match.png)](disk/screenshots/19_windows_checksum_match.png)

</details>

<details>
<summary>FTK Imager setup and image intake · Figures 20–32</summary>

**Figure 20.** Opens the signed installer properties and identifies the publisher.

[![Figure 20: ftk installer signature](disk/screenshots/20_ftk_installer_signature.png)](disk/screenshots/20_ftk_installer_signature.png)

**Figure 21.** Windows reports that the installer's digital signature is valid.

[![Figure 21: ftk signature valid](disk/screenshots/21_ftk_signature_valid.png)](disk/screenshots/21_ftk_signature_valid.png)

**Figure 22.** Shows technical details for the installer's signature.

[![Figure 22: ftk signature details](disk/screenshots/22_ftk_signature_details.png)](disk/screenshots/22_ftk_signature_details.png)

**Figure 23.** The installer lists CodeMeter Runtime as a prerequisite.

[![Figure 23: ftk prerequisite](disk/screenshots/23_ftk_prerequisite.png)](disk/screenshots/23_ftk_prerequisite.png)

**Figure 24.** Starts the FTK Imager installation wizard.

[![Figure 24: ftk setup welcome](disk/screenshots/24_ftk_setup_welcome.png)](disk/screenshots/24_ftk_setup_welcome.png)

**Figure 25.** The installer presents the license terms for review.

[![Figure 25: ftk license screen](disk/screenshots/25_ftk_license_screen.png)](disk/screenshots/25_ftk_license_screen.png)

**Figure 26.** Shows optional setup checkboxes. Leave unnecessary add-ons and the Defender exclusion unchecked.

[![Figure 26: ftk optional settings](disk/screenshots/26_ftk_optional_settings.png)](disk/screenshots/26_ftk_optional_settings.png)

**Figure 27.** The installer is ready to apply the selected settings.

[![Figure 27: ftk ready to install](disk/screenshots/27_ftk_ready_to_install.png)](disk/screenshots/27_ftk_ready_to_install.png)

**Figure 28.** The wizard reports that FTK Imager installed successfully.

[![Figure 28: ftk install complete](disk/screenshots/28_ftk_install_complete.png)](disk/screenshots/28_ftk_install_complete.png)

**Figure 29.** Opens Add Evidence Item to examine an existing image.

[![Figure 29: ftk add evidence menu](disk/screenshots/29_ftk_add_evidence_menu.png)](disk/screenshots/29_ftk_add_evidence_menu.png)

**Figure 30.** Selects Image File, not Physical Drive, for the synthetic evidence.

[![Figure 30: ftk image file source](disk/screenshots/30_ftk_image_file_source.png)](disk/screenshots/30_ftk_image_file_source.png)

**Figure 31.** Selects the verified `training.img` copy.

[![Figure 31: ftk browse image](disk/screenshots/31_ftk_browse_image.png)](disk/screenshots/31_ftk_browse_image.png)

**Figure 32.** Confirms the image path before adding the file to FTK Imager.

[![Figure 32: ftk confirm image](disk/screenshots/32_ftk_confirm_image.png)](disk/screenshots/32_ftk_confirm_image.png)

</details>

## Memory forensics: FTK Imager and Volatility 3

[Memory walkthrough](memory/README.md) · [Incident report](memory/incident-report.md) · [Figure index](memory/screenshots/README.md)

**Result:** Volatility found the known Notepad++ process by its PID and creation time. The RAM capture itself is private.

**Figure 40.** Volatility lists Notepad++ PID 9952, parent PID 8524, and the matching start time.

[![Figure 40: Volatility finds the known Notepad++ process](memory/screenshots/40_volatility_notepad_match.png)](memory/screenshots/40_volatility_notepad_match.png)

<details>
<summary>Live process, RAM capture, and Volatility checks · Figures 34–39</summary>

**Figure 34.** PowerShell records Notepad++ PID 9952 and its start time before memory capture.

[![Figure 34: notepad process baseline](memory/screenshots/34_notepad_process_baseline.png)](memory/screenshots/34_notepad_process_baseline.png)

**Figure 35.** Opens the FTK Imager Capture Memory dialog.

[![Figure 35: ftk capture memory menu](memory/screenshots/35_ftk_capture_memory_menu.png)](memory/screenshots/35_ftk_capture_memory_menu.png)

**Figure 36.** Sets the raw memory destination; pagefile and AD1 capture are not selected.

[![Figure 36: ftk memory options](memory/screenshots/36_ftk_memory_options.png)](memory/screenshots/36_ftk_memory_options.png)

**Figure 37.** FTK Imager reports that memory capture finished successfully.

[![Figure 37: ftk memory complete](memory/screenshots/37_ftk_memory_complete.png)](memory/screenshots/37_ftk_memory_complete.png)

**Figure 38.** PowerShell computes a SHA-256 baseline for the capture. No later comparison is shown.

[![Figure 38: memory sha256 recorded](memory/screenshots/38_memory_sha256_recorded.png)](memory/screenshots/38_memory_sha256_recorded.png)

**Figure 39.** Volatility reads the capture and identifies a 64-bit Windows system.

[![Figure 39: volatility windows info](memory/screenshots/39_volatility_windows_info.png)](memory/screenshots/39_volatility_windows_info.png)

</details>

## Separate HashWhisker threat hunt

[Hunt walkthrough](../../hunts/hashwhisker/README.md) · [Hunt report](../../hunts/hashwhisker/incident-report.md) · [Figure index](../../hunts/hashwhisker/screenshots/README.md)

This evidence belongs to a separate proactive hunt. The Notepad++ event was a benign telemetry check, not evidence of HashWhisker.

<details>
<summary>Kali checks · Figures 1–2</summary>

**Figure 1.** Creates an exact-file YARA rule for the published sample.

[![Figure 1: yara rule](../../hunts/hashwhisker/screenshots/01_yara_rule.png)](../../hunts/hashwhisker/screenshots/01_yara_rule.png)

**Figure 2.** The generic agent process was later identified as GeoClue, not Ligolo.

[![Figure 2: kali process candidate](../../hunts/hashwhisker/screenshots/02_kali_process_candidate.png)](../../hunts/hashwhisker/screenshots/02_kali_process_candidate.png)

</details>

<details>
<summary>Splunk and external intelligence · Figures 41–49</summary>

**Figure 41.** A matching Sysmon Event 1 confirms one benign Notepad++ process-start event reached Splunk.

[![Figure 41: splunk notepad control](../../hunts/hashwhisker/screenshots/41_splunk_notepad_control.png)](../../hunts/hashwhisker/screenshots/41_splunk_notepad_control.png)

**Figure 42.** An interim search counted 1,210 process starts with SHA-256; it was not the final hunt count.

[![Figure 42: splunk hash coverage](../../hunts/hashwhisker/screenshots/42_splunk_hash_coverage.png)](../../hunts/hashwhisker/screenshots/42_splunk_hash_coverage.png)

**Figure 43.** The exact published HashWhisker checksum returned no matching process-start events in this search.

[![Figure 43: splunk exact hash search](../../hunts/hashwhisker/screenshots/43_splunk_exact_hash_search.png)](../../hunts/hashwhisker/screenshots/43_splunk_exact_hash_search.png)

**Figure 44.** No Sysmon Event 3 rows with a destination IP appeared in the selected search window.

[![Figure 44: splunk network field check](../../hunts/hashwhisker/screenshots/44_splunk_network_field_check.png)](../../hunts/hashwhisker/screenshots/44_splunk_network_field_check.png)

**Figure 45.** The two published IP indicators returned no rows; missing Event 3 coverage limits the finding.

[![Figure 45: splunk indicator network search](../../hunts/hashwhisker/screenshots/45_splunk_indicator_network_search.png)](../../hunts/hashwhisker/screenshots/45_splunk_indicator_network_search.png)

**Figure 46.** Dropping the destination filter still returned zero Sysmon Event 3 records.

[![Figure 46: splunk event3 coverage](../../hunts/hashwhisker/screenshots/46_splunk_event3_coverage.png)](../../hunts/hashwhisker/screenshots/46_splunk_event3_coverage.png)

**Figure 47.** The `zeek` index returned no events in the selected window; network activity was not assessed.

[![Figure 47: splunk zeek inventory](../../hunts/hashwhisker/screenshots/47_splunk_zeek_inventory.png)](../../hunts/hashwhisker/screenshots/47_splunk_zeek_inventory.png)

**Figure 48.** VirusTotal showed 6 of 92 detections for the sample's reported HTTPS destination. This is external context, not local telemetry.

[![Figure 48: virustotal reported c2](../../hunts/hashwhisker/screenshots/48_virustotal_reported_c2.png)](../../hunts/hashwhisker/screenshots/48_virustotal_reported_c2.png)

**Figure 49.** VirusTotal showed 1 of 92 detections for the separate open-directory IP. This does not establish its use in the lab.

[![Figure 49: virustotal open directory](../../hunts/hashwhisker/screenshots/49_virustotal_open_directory.png)](../../hunts/hashwhisker/screenshots/49_virustotal_open_directory.png)

</details>

## The forensic process

1. **Prepare:** Get authorization and define which systems, evidence and time ranges are in scope.
2. **Identify:** List what could answer the question and what might disappear first. RAM and disk answer different questions.
3. **Preserve:** Protect originals, restrict access, use UTC and assign evidence IDs. In real cases, coordinate power and isolation decisions with the incident lead.
4. **Collect:** Record the collector, tool and version, source, UTC time, destination and integrity checksum. A live RAM capture necessarily changes some system state.
5. **Examine:** Work from a verified copy where practical. Read artifacts without executing them. Avoid mounting the practice disk image.
6. **Analyze:** Compare known values and build a short timeline. Identify what the evidence does not establish.
7. **Report:** Keep a private record of evidence handling, findings, limits, next action and owner. Never upload memory images, original logs, credentials, private addresses or unsanitized screenshots.

This lab uses the collection, examination, analysis and reporting sequence in [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final). The investigation reports are examples of training closeout, not incident declarations.
