# WinDbg Screenshot Evidence

[Back to the offline practice walkthrough](../offline-practice.md) · [WinDbg guide](../README.md)

**Date:** December 29, 2026 (HST)  
**Scope:** 34 original analyst-created screenshots from authorized training. Gray masks hide lab identifiers and personal paths; dark background detail was removed from two terminal captures. Original screenshots remain private and unchanged. The gallery excludes course answers, raw executables, trace files, credentials and unrelated lab data.

## Offline installation and lab preparation

<details>
<summary>View figures 01–15</summary>

### Figure 01

Verified the replacement Windows lab VM and confirmed antivirus and real-time protection were enabled.

![Figure 01: Verified the replacement Windows lab VM and confirmed antivirus and real-time protection were enabled.](01_new_vm_baseline.png)

### Figure 02

Confirmed the downloaded training archive was present; its unique archive identifier is masked.

![Figure 02: Confirmed the downloaded training archive was present; its unique archive identifier is masked.](02_training_archive_verified.png)

### Figure 03

Listed the extracted training files without running the executable.

![Figure 03: Listed the extracted training files without running the executable.](03_extracted_training_files.png)

### Figure 04

Recorded a SHA-256 fingerprint for the first training executable.

![Figure 04: Recorded a SHA-256 fingerprint for the first training executable.](04_todebug_sha256.png)

### Figure 05

Reviewed the Windows Assessment and Deployment Kit (ADK) installation location.

![Figure 05: Reviewed the Windows Assessment and Deployment Kit (ADK) installation location.](05_adk_installation_location.png)

### Figure 06

Reviewed the Windows Kits privacy prompt during ADK setup.

![Figure 06: Reviewed the Windows Kits privacy prompt during ADK setup.](06_adk_deployment_tools_selection.png)

### Figure 07

Confirmed the ISO creation utility (Oscdimg) was installed.

![Figure 07: Confirmed the ISO creation utility (Oscdimg) was installed.](07_oscdimg_verification.png)

### Figure 08

Downloaded the official WinDbg installer; winget verified the package hash.

![Figure 08: Downloaded the official WinDbg installer; winget verified the package hash.](08_windbg_offline_download.png)

### Figure 09

Recorded the installer fingerprint before moving it to the virtual disc.

![Figure 09: Recorded the installer fingerprint before moving it to the virtual disc.](09_windbg_installer_sha256.png)

### Figure 10

Confirmed that the offline installer ISO file was created and recorded its size.

![Figure 10: Confirmed that the offline installer ISO file was created and recorded its size.](10_windbg_iso_creation.png)

### Figure 11

Selected the installer ISO for the VMware virtual CD/DVD drive.

![Figure 11: Selected the installer ISO for the VMware virtual CD/DVD drive.](11_windbg_iso_attached.png)

### Figure 12

Confirmed the installer disc was accessible on drive E:.

![Figure 12: Confirmed the installer disc was accessible on drive E:.](12_windbg_iso_integrity_verification.png)

### Figure 13

Compared the installer fingerprint on the mounted disc with the source.

![Figure 13: Compared the installer fingerprint on the mounted disc with the source.](13_windbg_installer_hash_match.png)

### Figure 14

Installed WinDbg and verified version 1.2612.1001.0.

![Figure 14: Installed WinDbg and verified version 1.2612.1001.0.](14_windbg_installation_verified.png)

### Figure 15

Opened the debugger and confirmed the command interface was ready.

![Figure 15: Opened the debugger and confirmed the command interface was ready.](15_windbg_main_interface.png)

</details>

## Static file checks

<details>
<summary>View figures 16–18</summary>

### Figure 16

Identified a second executable with the same name but a different file size.

![Figure 16: Identified a second executable with the same name but a different file size.](16_todebug_project_files.png)

### Figure 17

Compared both file fingerprints and confirmed the files were different.

![Figure 17: Compared both file fingerprints and confirmed the files were different.](17_todebug_hash_comparison.png)

### Figure 18

Checked the first executable's digital signature; it was not signed.

![Figure 18: Checked the first executable's digital signature; it was not signed.](18_todebug_signature.png)

</details>

## Harmless live debugger validation

<details>
<summary>View figures 19–23</summary>

### Figure 19

Opened a harmless Windows Command Processor session and identified its module.

![Figure 19: Opened a harmless Windows Command Processor session and identified its module.](19_windbg_loaded_module.png)

### Figure 20

Reviewed the Command Processor's version, publisher and mapped image size.

![Figure 20: Reviewed the Command Processor's version, publisher and mapped image size.](20_windbg_module_details.png)

### Figure 21

Examined the executable header, including image size and library references.

![Figure 21: Examined the executable header, including image size and library references.](21_windbg_pe_header.png)

### Figure 22

Reviewed the resource and relocation sections of the harmless executable.

![Figure 22: Reviewed the resource and relocation sections of the harmless executable.](22_windbg_pe_sections.png)

### Figure 23

Listed six modules loaded in the harmless practice session.

![Figure 23: Listed six modules loaded in the harmless practice session.](23_windbg_loaded_modules.png)

</details>

## Recorded activity analysis (TTD)

<details>
<summary>View figures 24–34</summary>

### Figure 24

Organized the course-provided TTD recording and recorded its file fingerprint.

![Figure 24: Organized the course-provided TTD recording and recorded its file fingerprint.](24_ttd_recording_sha256.png)

### Figure 25

Created a virtual disc containing only the recording; listed the disc contents.

![Figure 25: Created a virtual disc containing only the recording; listed the disc contents.](25_ttd_recording_iso.png)

### Figure 26

Mounted the recording ISO in the Windows lab and confirmed the disc was healthy.

![Figure 26: Mounted the recording ISO in the Windows lab and confirmed the disc was healthy.](26_ttd_iso_mounted.png)

### Figure 27

Verified the recording's SHA-256 fingerprint matched the Kali copy.

![Figure 27: Verified the recording's SHA-256 fingerprint matched the Kali copy.](27_ttd_recording_hash_verification.png)

### Figure 28

Opened the saved recording at its initial trace position, without starting the original executable.

![Figure 28: Opened the saved recording at its initial trace position, without starting the original executable.](28_windbg_ttd_recording_opened.png)

### Figure 29

Identified the executable module in the existing recording.

![Figure 29: Identified the executable module in the existing recording.](29_ttd_recorded_module.png)

### Figure 30

Reviewed the recorded module's image size and symbol status.

![Figure 30: Reviewed the recorded module's image size and symbol status.](30_ttd_module_details.png)

### Figure 31

Reviewed the available TTD analysis categories.

![Figure 31: Reviewed the available TTD analysis categories.](31_windbg_ttd_session.png)

### Figure 32

Confirmed that recorded heap information was available.

![Figure 32: Confirmed that recorded heap information was available.](32_ttd_recorded_data.png)

### Figure 33

Reviewed a table of 22 recorded module and thread events.

![Figure 33: Reviewed a table of 22 recorded module and thread events.](33_ttd_event_timeline.png)

### Figure 34

Identified two recorded threads and their recorded activity ranges.

![Figure 34: Identified two recorded threads and their recorded activity ranges.](34_ttd_thread_analysis.png)

</details>
