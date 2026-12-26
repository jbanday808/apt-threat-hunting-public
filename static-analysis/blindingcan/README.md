# Static analysis and preparation

[Back to walkthrough](../../malware/blindingcan/README.md) · [Next: Reverse engineering](../../reverse-engineering/blindingcan/README.md)

## Step 1 – Understand the threat

Review the [original research](https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain). This program paraphrases selected observations from the published timeline, not original captured logs. The exercise uses a harmless executable; it does not recreate the backdoor.

| Research observation | Reported scope |
|---|---|
| September 2, 2026 | Related loader in the Philippines |
| November 9–18, 2026 | Investigated Japanese computer; backdoor and related tooling |
| December 13–14, 2026 | Related loader observations in Japan |
| Initial access | Unknown in the primary case |

## Step 2 – Prepare the lab

Use a verified clean Windows VM with licensed tools. Disable external connectivity, shared folders, clipboard and drag-and-drop for the investigation. Create a pre-analysis snapshot.

![Figure 01: Pre-analysis VM snapshot recorded; not proof of a clean VM.](../../malware/blindingcan/screenshots/01_vm_baseline.png)

*Figure 01: Pre-analysis VM snapshot recorded; not proof of a clean VM.*

**Limitation:** The snapshot is a restore point, not proof of a clean machine. The guest network adapter was disabled and no default routes were returned. The existing VM had previously handled malware; cleanliness was not verified.

Open Visual Studio Installer → Modify → select **Desktop development with C++**, MSVC x64/x86 build tools and Windows SDK. Install tools in a separate clean environment or from a trusted offline layout when needed. Do not reconnect a VM containing samples.

![Figure 02: Visual Studio Desktop development with C++ workload selected.](../../malware/blindingcan/screenshots/02_visual_studio_cpp_workload.png)

*Figure 02: Visual Studio Desktop development with C++ workload selected.*

Review antivirus protection in administrator PowerShell:

~~~powershell
Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, FullScanEndTime
~~~
**Purpose:** Check current protection and whether Defender recorded a completed full scan.

~~~powershell
Get-MpThreatDetection | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, Resources
~~~
**Purpose:** View recorded detections without opening any sample.

~~~powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1000,1001,1002,1116,1117,2030; StartTime=(Get-Date).AddHours(-2)} -ErrorAction SilentlyContinue | Format-List TimeCreated, Id, Message
~~~
**Purpose:** Find scan, detection and remediation events.

![Figure 03: Defender full scan interrupted; offline scan scheduled; completion not verified.](../../malware/blindingcan/screenshots/03_defender_scan_event_review.png)

*Figure 03: Defender full scan interrupted; offline scan scheduled; completion not verified.*

**Finding:** Full scan began and stopped before completion; an offline scan was scheduled. No detection was returned by the shown local query. Subsequent validation confirmed a second full scan completed at 9:30:34 PM HST ([Figure 56](../../malware/wannacry/screenshots/56_defender_final_full_scan_results.png)); the scoped active-threat check returned no records. These checks do not guarantee that the VM is completely clean. See [troubleshooting](../../malware/blindingcan/troubleshooting/README.md).

## Step 3 – Create and build the program

**What is source code?** Human-readable instructions used to create a program. For example, the provided script counts research observations, gaps and categories.

1. In Visual Studio select **Create a new project → Console App (C++)**.
2. Name it `BlindingCan`; location `C:\DFIR-Training\BLINDINGCAN-IDA`.
3. Paste the [v3.1 research analyzer](../../malware/blindingcan/source/blindingcan_report_analysis_v3_1.c) into `BlindingCan.cpp`.
4. Save the source and select **Debug | x64**. (The completed build used .cpp; the source is C-compatible.)
5. Choose **Build → Build Solution** or press **Ctrl+Shift+B**. Do not launch the debugger.

![Figure 04: C-compatible v3.1 research-summary source in Visual Studio.](../../malware/blindingcan/screenshots/04_blindingcan_source_code.png)

*Figure 04: C-compatible v3.1 research-summary source in Visual Studio.*

![Figure 05: Debug x64 build: 1 succeeded, 0 failed.](../../malware/blindingcan/screenshots/05_visual_studio_build_results.png)

*Figure 05: Debug x64 build: 1 succeeded, 0 failed.*

**Finding:** The build succeeded once with zero failures.

## Step 4 – Verify the compiled file

**What is SHA-256?** A digital fingerprint calculated from a file's contents. Changing the contents normally changes the fingerprint. Matching fingerprints help confirm evidence has not changed.

~~~powershell
Set-Location 'C:\DFIR-Training\BLINDINGCAN-IDA\BlindingCan\x64\Debug'
~~~
**Purpose:** Open the folder containing the compiled training executable.

~~~powershell
Get-Item .\BlindingCan.exe | Select-Object Name, Length, LastWriteTime
~~~
**Purpose:** Confirm the executable exists and record its size.

~~~powershell
Get-FileHash .\BlindingCan.exe -Algorithm SHA256
~~~
**Purpose:** Record the training executable's baseline fingerprint.

![Figure 06: 69,632-byte locally compiled EXE; baseline SHA-256.](../../malware/blindingcan/screenshots/06_blindingcan_executable_hash_verification.png)

*Figure 06: 69,632-byte locally compiled EXE; baseline SHA-256.*

**Verified file:** 69,632 bytes (68 KiB); SHA-256 `73F9FBE0F2CBBEDC5BAC0AEFDEE1394BE571CDEFCD2F44268C26BDB354EAC703`. This is a local training-build fingerprint, not a BLINDINGCAN malware indicator. Other builds may produce different hashes.

[Next: Reverse engineering](../../reverse-engineering/blindingcan/README.md)
