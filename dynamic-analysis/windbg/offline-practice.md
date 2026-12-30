# WinDbg Offline Setup and Recorded Analysis

[Back to the WinDbg guide](README.md) · [Command reference](commands.md) · [All 34 screenshots](screenshots/README.md)

**Date:** December 29, 2026 (HST)  
**Status:** Local practice completed; HTB Academy module in progress.  
**Scope:** Authorized training, not a production investigation.

## Summary

I installed Microsoft WinDbg offline, verified file integrity, inspected a harmless Windows program and analyzed a previously recorded training session. The TTD timeline showed 22 events and two threads.

## Step 1 – Prepare and install WinDbg offline

- Confirmed Microsoft Defender Antivirus and real-time protection were enabled.
- Downloaded the official Windows debugger on the host and prepared an installer ISO with the Windows ADK.
- Compared the installer SHA-256 fingerprint before and after transfer, installed the package and verified WinDbg version **1.2612.1001.0**.

**Example:** After installing the verified package, `Get-AppxPackage -Name Microsoft.WinDbg` confirmed the installed version.

![Figure 14: WinDbg installation verified](screenshots/14_windbg_installation_verified.png)

**Why it matters:** Offline installation avoids unnecessary exposure of the analysis VM. A matching hash confirms that the checked copies contain identical bytes.

[Figures 01–15](screenshots/README.md#offline-installation-and-lab-preparation)

## Step 2 – Verify training files without execution

- Listed the extracted files and compared two same-named executables. Different file sizes and SHA-256 fingerprints confirmed distinct files.
- Checked the digital signature of one executable. Windows reported `NotSigned`, which alone does not establish malware.

**Example:** Two executables shared the same filename but produced different SHA-256 fingerprints. The analyst must treat each file as separate evidence.

![Figure 17: Comparing two file fingerprints](screenshots/17_todebug_hash_comparison.png)

**Why it matters:** File verification identifies the evidence before analysis and helps prevent mixing results from different files.

[Figures 16–18](screenshots/README.md#static-file-checks) (initial file checks also appear in figures 02–04).

## Step 3 – Validate WinDbg with a harmless application

Used the Windows Command Processor (`cmd.exe`) in a benign live debugging session.

| Command | Short overview |
|---|---|
| `lm m cmd` | Identifies the selected program's loaded module. |
| `lmvm cmd` | Displays module details and mapped image size. |
| `!dh -f MODULE_BASE` | Displays executable header information. |
| `!dh -s MODULE_BASE` | Lists named sections of the executable. |
| `lm` | Lists the program and supporting libraries. |

**Example:** Open a known harmless program such as `cmd.exe` in WinDbg, wait for the initial pause and run `lmvm cmd` in the Command window. The output displays the program's version and mapped image size.

![Figure 20: Command Processor module details](screenshots/20_windbg_module_details.png)

**Finding:** Six modules were visible at the selected pause. The Command Processor's mapped image size was `0x6F000` (444 KiB), not its total process memory.

[Figures 19–23](screenshots/README.md#harmless-live-debugger-validation)

## Step 4 – Analyze a saved Time Travel Debugging recording

**What is TTD?** Time Travel Debugging lets an analyst review previously recorded program activity without launching the original executable.

1. Recorded the training trace's SHA-256 fingerprint on Kali and packaged only the trace into an ISO.
2. Transferred the ISO to the Windows lab VM, disabled its network before analysis, mounted the disc and verified the trace fingerprint matched.
3. Opened a working copy in WinDbg; the recorded executable was a separate training program, not either static sample.

**Example:** Compare the SHA-256 fingerprint of the recording on Kali with the fingerprint of its Windows copy. A match confirms the transferred bytes are identical.

![Figure 27: Recording fingerprint on Windows](screenshots/27_ttd_recording_hash_verification.png)

Compare with [Figure 24: Original Kali fingerprint](screenshots/24_ttd_recording_sha256.png). In WinDbg, use **File → Open trace file** to open the working copy of the recording, not the original executable.

| Command | Short overview |
|---|---|
| `lm m MODULE_NAME` | Identifies a loaded module in the recording. |
| `lmvm MODULE_NAME` | Displays module metadata. |
| `dx @$cursession.TTD` | Displays available TTD analysis objects. |
| `dx @$cursession.TTD.Data` | Lists recorded data categories. |
| `dx -g @$curprocess.TTD.Events` | Displays the recorded event timeline as a table. |
| `dx -g @$curprocess.TTD.Threads` | Displays recorded threads and activity ranges. |

### Findings

| Observation | Result |
|---|---:|
| Module load events | 9 |
| Module unload events | 9 |
| Thread creation events | 2 |
| Thread termination events | 2 |
| Total displayed events | 22 |
| Recorded threads | 2 |

**Example:** The TTD event table showed which libraries loaded or unloaded and when threads began or ended. The recorded thread view showed two units of work.

![Figure 33: Recorded event timeline](screenshots/33_ttd_event_timeline.png)

![Figure 34: Recorded thread activity](screenshots/34_ttd_thread_analysis.png)

A trace position is a location in the recording, not a clock time. Deferred symbols indicate that readable debugger labels may be loaded when needed. Recorded events describe the captured session only; a matching fingerprint does not establish publisher authenticity or prove a file is safe.

[Figures 24–34](screenshots/README.md#recorded-activity-analysis-ttd)

## Setup and integrity command overview

| Command or utility | Purpose |
|---|---|
| `Get-MpComputerStatus` | Checks antivirus protection status. |
| `winget download` | Downloads the official installer without installing it. |
| `Oscdimg` | Creates a virtual disc image from selected files. |
| `Get-FileHash -Algorithm SHA256` | Calculates a file fingerprint on Windows. |
| `Add-AppxPackage` | Installs a local Windows application package. |
| `Get-AppxPackage -Name Microsoft.WinDbg` | Verifies the installed debugger version. |
| `Get-AuthenticodeSignature` | Checks a file's digital signature. |
| `sha256sum` | Calculates a file fingerprint on Kali Linux. |
| `genisoimage` / `isoinfo` | Creates an ISO and lists its contents. |
| `Mount-DiskImage` / `Get-Volume` | Mounts a virtual disc and identifies its drive letter. |

## Key accomplishments

- Offline debugger installation and validation.
- File integrity and digital signature review.
- Windows executable headers and module analysis.
- Recorded timeline and thread analysis with evidence-backed reporting.

## Why it matters

WinDbg helps a security analyst understand program behavior, establish event sequences and document reliable findings for incident response. A saved recording allows review without relaunching the source executable.

## References

- [Microsoft: Install WinDbg](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windbg-install-preview)
- [Microsoft: Download and install Windows ADK](https://learn.microsoft.com/en-us/windows-hardware/get-started/adk-install)
- [Microsoft: Time Travel Debugging overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview)
- [Microsoft: TTD object model](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-object-model)

**Evidence policy:** All public screenshots are sanitized analyst-created captures. Keep private training materials, assessment answers, raw recordings and sample executables outside the public repository.
