# Investigation 2: Find a known process in a Windows memory capture

## Case overview

**What is memory forensics?** Memory forensics is the examination of information captured from a computer's temporary working memory (RAM). For example, an analyst may find a text editor that was running when the memory was captured. A process appearing in memory does not prove it was malicious.

- **Goal:** Find a known Notepad++ process in an authorized Windows RAM capture.
- **Setup:** Clean Windows lab VM, PowerShell, FTK Imager, Volatility 3, and private storage for the capture.
- **What you did:** [Start with Step 1](#step-1-install-volatility-3-in-its-own-environment), record the process, then compare it with the memory results.
- **What you found:** Volatility found PID 9952 with the matching start time. [Worked result](#step-5-find-the-known-process)
- **What you’d do differently:** Document acquisition integrity separately and never publish the raw memory dump.

## Evidence screenshots

The screenshots sit beside the capture and verification steps. [Open the complete figure index](screenshots/README.md).

[DFIR overview](../README.md) · [Completed memory report](../../../incident-response/windows-dfir/memory-report.md) · [Disk investigation](../disk/README.md)

**Question:** Can Volatility find the same Notepad++ process that PowerShell saw before a RAM capture?

**You need:** An authorized, isolated Windows lab VM, Python, FTK Imager or an approved capture tool, and enough private storage for the dump (allow at least the VM's RAM size plus working space). Allow about 25–45 minutes; acquisition, hashing, and symbol downloads may take longer. This is **not** the synthetic `training.img` from the disk lab.

**Privacy:** A live RAM image can include credentials, tokens, and file content. Use a clean lab with no sensitive accounts or documents loaded. Do not submit the RAM dump to GitHub, a public scanner, or chat. Do not disable endpoint security for a capture. If you can't use a clean VM, use a trusted training image and label the live-PID comparison **not performed**.

## Tools and software used

| Tool | What it does | How it was used in the investigation |
|---|---|---|
| Windows / Notepad++ | Provide a controlled, harmless test program. | Started a known process for comparison. |
| PowerShell | Runs Windows commands and checks files. | Recorded the process ID and start time before acquisition. |
| FTK Imager | Captures memory for authorized forensic review. | Collected a RAM image from the training VM. |
| Python / Volatility 3 | Run memory examination tools. | Identified Windows information and found the known Notepad++ process. |
| Sysmon / Splunk | Record and search selected system activity. | Corroborated one process-start event in the separate Splunk review. |

## Step 1. Install Volatility 3 in its own environment

**What is Volatility 3?** Volatility 3 is a forensic tool used to examine saved memory captures. For example, an analyst can use it to look for a known program that was running at the time of capture. The raw memory image remains private.

Open PowerShell **inside** the Windows lab VM. Run one block at a time.

~~~powershell
py -3 --version
~~~

**What it does:** Checks which Python 3 version the Windows launcher will use.

Checks for Python. If `py` is not installed but `python --version` works, substitute `python` for `py -3` in the next command. Otherwise install a supported Python release from [Python for Windows](https://www.python.org/downloads/windows/).

~~~powershell
py -3 -m venv "$HOME\volatility-lab"
~~~

**What it does:** Creates an isolated Python environment for Volatility.

Creates a separate environment. Wait for the prompt to return.

~~~powershell
& "$HOME\volatility-lab\Scripts\python.exe" -m pip install volatility3
~~~

**What it does:** Installs Volatility 3 inside that environment without changing the system Python packages.

Installs Volatility from its package using that environment's Python.

~~~powershell
& "$HOME\volatility-lab\Scripts\vol.exe" -h
~~~

**What it does:** Displays Volatility’s help to verify the install.

Expect the version and help. Stop and resolve installation errors before capture. The recorded run used Volatility 3 version 2.28.2.

## Step 2. Start the known process and record its baseline

**What is a process ID (PID)?** A PID is a number Windows assigns to an instance of a running program. For example, two separate instances of an application may have different numbers. Matching a PID with the program name and start time helps identify the specific process in the records.

Open a blank tab in **Notepad++** and type a harmless marker such as `Volatility training control`. Leave that same process open. A saved document is not needed. If you prefer Windows Notepad, substitute its process name in the check below.

~~~powershell
Get-Process -Name 'notepad++' | Select-Object Id, @{Name='StartUTC';Expression={$_.StartTime.ToUniversalTime().ToString('o')}}
~~~

**What it does:** Records the running Notepad++ process ID and start time in UTC for later comparison.

Record the PID and UTC creation time. If there is more than one instance, identify which one you intend to track. Recheck the PID if you restart it. The practice only asks whether the process was listed, not whether the text typed in it could be recovered.

**Evidence checkpoint: Record PID and start time before capture (Figure 34)**

**Figure 34.** PowerShell records Notepad++ PID 9952 and its start time before memory capture.

[![Figure 34: notepad process baseline](screenshots/34_notepad_process_baseline.png)](screenshots/34_notepad_process_baseline.png)

## Step 3. Capture RAM with FTK Imager

**What is RAM?** RAM (Random Access Memory) is temporary storage a computer uses while it is running. For example, it holds information about open programs. A memory capture preserves some of that information at a particular time; it may contain private data and must be protected.

**What is FTK Imager?** FTK Imager is a forensic tool used to collect and examine digital evidence. For example, an analyst can open a verified disk image and read a document inside it. The tool also supports evidence capture; only the type of acquisition performed in this lab is claimed.

**Download requirement:** The [free FTK Imager registration form](https://go.exterro.com/l/43312/2023-05-03/fc4b78) asks for a **business email address**. A personal email address was not accepted in this lab. Use a business address you’re authorized to use.

Use **File → Capture Memory** in FTK Imager on the lab VM. Choose a private, existing local folder such as `DFIR-Training` under your Windows user folder and name the output `windows-lab-training.mem` (or your own lab filename). Keep **Include pagefile** and **Create AD1 file** unchecked. Start the capture while the known process is still running. Wait for the completed status before touching the output. If FTK cannot capture, record the error and use an approved acquisition option; don't bypass security.

<details>
<summary>FTK Imager: Set up and complete the RAM capture (Figures 35–37)</summary>

**Figure 35.** Opens the FTK Imager Capture Memory dialog.

[![Figure 35: ftk capture memory menu](screenshots/35_ftk_capture_memory_menu.png)](screenshots/35_ftk_capture_memory_menu.png)

**Figure 36.** Sets the raw memory destination; pagefile and AD1 capture are not selected.

[![Figure 36: ftk memory options](screenshots/36_ftk_memory_options.png)](screenshots/36_ftk_memory_options.png)

**Figure 37.** FTK Imager reports that memory capture finished successfully.

[![Figure 37: ftk memory complete](screenshots/37_ftk_memory_complete.png)](screenshots/37_ftk_memory_complete.png)

</details>

~~~powershell
$Dump = Join-Path $HOME 'DFIR-Training\windows-lab-training.mem'
~~~

**What it does:** Sets the path to the saved memory capture; it does not create the capture.

Sets the path to the capture. Use the actual filename and folder from FTK.

~~~powershell
Get-Item -LiteralPath $Dump | Select-Object Name, Length, LastWriteTimeUtc
~~~

**What it does:** Shows the capture’s name, size, and last-modified time in UTC.

Verify the file exists and has a nonzero size. This alone doesn't establish completeness.

~~~powershell
Get-FileHash -LiteralPath $Dump -Algorithm SHA256
~~~

**What it does:** Calculates the capture’s SHA-256 for the evidence record.

Record the checksum, capture date and time in UTC, tool version, image size, and handling details in a private evidence log. If using a separate working copy, hash it and require a match before using it. This walkthrough reads the saved lab capture without mounting, modifying or extracting anything from it. Keep its content private.

**Evidence checkpoint: Record the memory capture checksum (Figure 38)**

**Figure 38.** PowerShell computes a SHA-256 baseline for the capture. No later comparison is shown.

[![Figure 38: memory sha256 recorded](screenshots/38_memory_sha256_recorded.png)](screenshots/38_memory_sha256_recorded.png)

## Step 4. Check whether Volatility can parse Windows

**What is memory parsing?** Parsing means reading the captured information in a form the tool can understand. For example, Volatility may identify the version of Windows recorded in memory. If the tool cannot interpret the capture, the result is a limitation, not proof of no activity.

~~~powershell
& "$HOME\volatility-lab\Scripts\vol.exe" -f $Dump windows.info
~~~

**What it does:** Reads Windows system information from the saved memory capture.

Expect Windows system information if the capture is supported. The first Windows run may retrieve symbols from Microsoft. If Volatility reports a layer or symbol error, first verify the exact file, capture completion, size and permitted symbol-server connectivity. Stop rather than interpreting a parse error as no processes.

**Evidence checkpoint: Confirm Volatility reads the Windows capture (Figure 39)**

**Figure 39.** Volatility reads the capture and identifies a 64-bit Windows system.

[![Figure 39: volatility windows info](screenshots/39_volatility_windows_info.png)](screenshots/39_volatility_windows_info.png)

## Step 5. Find the known process

**What is a parent process ID (PPID)?** A PPID identifies the program that started another process. For example, a text editor may be launched by Windows Explorer. Reviewing the PID, parent ID, program name and start time helps establish context.

Replace `1234` with the live PID you recorded. If you are using a trusted external training dump instead of your own capture, omit `--pid 1234` and document an observed process without claiming a live match.

~~~powershell
& "$HOME\volatility-lab\Scripts\vol.exe" -f $Dump windows.pslist --pid 1234
~~~

**What it does:** Lists the process with the specified ID from the capture. Replace the example ID with the one you recorded.

Check **PID, PPID, ImageFileName, and CreateTime**. Match PID, image and creation time against the baseline. PPID identifies the parent process ID recorded in the image. It is not a Sysmon ProcessGuid. A PID can be reused, so don't rely on it by itself.

**Expected:** One row for the live control and a close creation-time match. No row means the process was not identified with this plugin and filter in this capture; check the PID and timing first. It is not proof that the process never ran.

**Evidence checkpoint: Find the known process in the capture (Figure 40)**

**Figure 40.** Volatility lists Notepad++ PID 9952, parent PID 8524, and the matching start time.

[![Figure 40: volatility notepad match](screenshots/40_volatility_notepad_match.png)](screenshots/40_volatility_notepad_match.png)

## Step 6. Report the result without overclaiming

**How to read the results:** What was found describes the available evidence. What it means explains what that evidence supports and what remains uncertain.

**Finding:** Volatility identified the known Notepad++ program with PID 9952 and the matching creation time. A separate Sysmon Event ID 1 was found in Splunk. These checks verified the training activity, not a malicious process.

Record the capture tool, version, source, UTC, checksum location, and process fields. Mark **not run** or **not verified** if you don't have corresponding evidence. Do not publish raw RAM, private paths or unrelated process rows. This result verifies the known process was visible in the training image. It does not establish malware, compromise, or what the process did. [Read the completed memory report](../../../incident-response/windows-dfir/memory-report.md).

**Optional cross-check:** Search the same lab host's existing Sysmon Event 1 in Splunk for the process name, PID and creation time. A matching event validates delivery of that event only. It does not validate network logging or replace the memory result.

[See the matching Splunk Event 1 in Figure 41](../../../threat-hunt/hashwhisker/screenshots/README.md#figure-41-splunk-notepad-control).

**References:** [Volatility 3 quick start](https://github.com/volatilityfoundation/volatility3#quick-start) · [Exterro FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager) · [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
