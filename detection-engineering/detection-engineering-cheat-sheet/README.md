# Detection Engineering Cheat Sheet | Defensive Research & Windows Telemetry

**Author:** James Banday  
**Date:** December 28, 2026 (Hawaii Standard Time)  
**Status:** Module completed (29/29 sections; 94/94 exercises); living defensive study reference  
**Outcome:** Completed authorized detection engineering training; researched security techniques, reviewed recorded evidence and practiced validating defensive findings.

[HTB Academy completion achievement](https://academy.hackthebox.com/achievement/865385/558) · [Completion screenshot](screenshots/12_htb_detection_engineering_completion.png)

![HTB Academy Introduction to Detection Engineering completed: 94 of 94 exercises, 29 Dec 2026](screenshots/12_htb_detection_engineering_completion.png)

A beginner-friendly reference for authorized defensive practice. Each step includes commands, short overviews and examples.

> Learning context: Hack The Box Academy's Introduction to Detection Engineering. This is not a course solution or walkthrough. It does not contain assessment questions, flags, lab credentials, proprietary course material or lab-specific answers.

## Overview

### What is detection engineering?

Creating and validating ways to identify suspicious activity. For example, an analyst can monitor unusual processes rather than relying only on a known malicious file name.

### What is Summiting the Pyramid?

**Summiting the Pyramid** helps analysts rate the reliability and recording source of each detection clue.

![Summiting the Pyramid: how security clues relate to behaviors, tools and short-lived details, and five levels of detection strength](diagrams/summiting-the-pyramid-large-text.svg)

**How to read it:** Compare clues, tools and behaviors. Level 1 describes specific details; Level 5 describes behavior essential to a technique.

**Example:** Look for a recurring suspicious behavior instead of relying on one filename. Test the detection with reliable evidence.

**Key takeaway:** Collect reliable evidence, design alerts around meaningful behavior, and regularly test and improve each alert.

**Source:** [MITRE CTID — Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/).

### What I learned

| Concept | Plain-language meaning |
|---|---|
| Summiting the Pyramid | Build stronger detections using meaningful behaviors, reliable evidence, and ongoing validation. |
| [MITRE ATT&CK](https://capec.mitre.org/about/attack_comparison.html) | Adversarial Tactics, Techniques, and Common Knowledge. A common vocabulary for attacker goals (tactics), methods (techniques) and individual implementations (procedures). |
| [MITRE Cyber Analytics Repository (CAR)](https://car.mitre.org/) | Example detection analytics and their required evidence sources. |
| [MITRE D3FEND](https://d3fend.mitre.org/faq/) | Detection, Denial, and Disruption Framework Empowering Network Defense. Documents defensive methods and the related system artifacts. |
| ATT&CK Navigator | Color-coded visual comparison of techniques across hunts. |
| Windows telemetry | Records and observations that describe activity on a computer. |
| Windows application programming interface and Frida | Windows functions and a tool for observing their arguments in an authorized test process. |
| Static and dynamic analysis | Inspect what a program may do, then verify what was observed during execution. |
| Debugger troubleshooting | Resolve interpreter and library compatibility issues before collecting runtime evidence. |
| Host and network detection scoring | Classify observable behaviors and the telemetry that records each behavior. |
| PUA investigation | Review recorded process, network and file activity and compare it with static file information. |
| Suspicious DLL and registry activity | Compare library-load and registry records with a known-good configuration. |
| Process injection and memory protection | Compare file evidence, process relationships and memory-related observations. |
| Suspicious DLL loading and thread activity | Distinguish imported capabilities from recorded library loads and thread-related observations. |
| Credential access investigation | Correlate process-access records with other evidence before determining an outcome. |
| Privilege and COM registration investigation | Compare administrative and shared-component activity against an approved baseline. |
| ETW-TI and call stack analysis | Examine historical telemetry, verify process identity and document evidence gaps. |
| Ghidra terminology | Understand static-analysis views, symbols, functions and their limitations. |
| Alert fine-tuning | Improve alert quality and analyst workflow without losing detection coverage. |

**Analysis objective:** Choose a technique, check the records, validate a harmless example and document what the evidence supports.

## Tools and software used

| Tool | Purpose |
|---|---|
| Kali Linux | A cybersecurity practice environment for running and learning security tools. |
| Python | A programming language used to collect, organize and analyze security information. |
| curl | Downloads public information from websites using commands. |
| jq | Extracts specific information from structured data, making it easier to review. |
| grep | Searches files and command output for matching words or patterns. |
| ATT&CK Python Client | Retrieves information about known attacker behaviors from the MITRE knowledge base. |
| ATT&CK Navigator | Displays attacker behaviors on a color-coded map to compare threat hunts. |
| Windows PowerShell | Uses commands to inspect Windows settings, files and security logs. |
| Windows Command Prompt | Runs Windows commands and starts simple programs for testing. |
| Anaconda | Provides Python and tools for managing software in one place. |
| Conda | Creates separate workspaces and manages the software installed in each. |
| Frida | Shows function calls and information passed during program activity. |
| Microsoft Sysmon (System Monitor) | Records selected program, network and file activity for security investigations when configured. |
| Splunk Enterprise | Searches and organizes collected security records. |
| Zeek | Records network protocol and connection metadata for investigation. |
| Microsoft Process Monitor | Records live program, file, and registry activity. |
| Ghidra | Examines executable files and, with a configured debugger, observes running programs. |
| Windows debugger engine (WinDbg / DbgEng) | Connects Ghidra to Windows processes for runtime observation. |
| Interactive Disassembler (IDA) | Inspects executable code without running it. |
| System Informer | Displays process information, loaded libraries and memory permissions. |

## Step-by-step investigation

Use the sections in order, or jump to the area you need:

- [1–5: Research and threat hunt comparison](#1-kali-linux--command-essentials)
- [6–10: Windows records and analysis tools](#6-windows--understand-telemetry-and-check-visibility)
- [11–15: Defensive investigations](#11-regsvr32--classify-defensive-observables-with-summiting-the-pyramid)
- [15: Suspicious DLL loading and thread activity](#15-suspicious-dll-loading-and-thread-activity--correlate-static-and-recorded-evidence)
- [16–18: Credential access, privilege, COM and advanced telemetry](#16-credential-access-investigation--evaluate-the-evidence)
- [19: Ghidra key terms and Windows API functions](#19-ghidra--important-key-terms)
  - [First-time reverse engineering function reference](#windows-api-functions--first-time-reverse-engineering-reference)
- [20: Alert fine-tuning and review model](#20-alert-fine-tuning--from-initial-alert-to-continuous-review)
- [Module completion and accomplishments](#module-completion-and-accomplishments)
- [Why it matters](#why-it-matters)
- [Module review](#module-review)

### 1. Kali Linux – Command essentials

```bash
python3 -m venv ~/attackcti-env
```
**Overview:** Creates an isolated Python environment.

```bash
source ~/attackcti-env/bin/activate
```
**Overview:** Activates the environment.

```bash
python -m pip install attackcti requests taxii2-client
```
**Overview:** Installs the Python packages for working with ATT&CK data. If installation fails, consult the [ATT&CK Python Client documentation](https://attackcti.com/).

```bash
python -m pip show attackcti
```
**Overview:** Displays the installed package version.

| Command pattern | Overview |
|---|---|
| `curl -fsSL URL` | Retrieves public content and follows redirects. |
| `jq 'keys'` | Lists the fields in a JavaScript Object Notation response, a structured data format. |
| `grep -i 'term' file.txt` | Finds matching text without case sensitivity. |
| `grep -oE 'pattern' file.txt` | Displays only the matching text. |
| `sed 's/<[^>]*>//g'` | Removes simple Hypertext Markup Language tags from text; not a complete web-page parser. |
| `xdg-open FILE_OR_URL` | Opens a file or website in the default application. |

Replace the placeholders with your chosen public reference or authorized file. URL means Uniform Resource Locator (web address).

### 2. MITRE ATT&CK – Research attacker behavior

Activate the Python environment before running the commands below. Each command retrieves public ATT&CK data without requiring a target system.

```bash
python3 -c "from attackcti import attack_client; c=attack_client(); print(sorted(c.get_enterprise().keys()))"
```
**Overview:** Lists the available Enterprise ATT&CK data categories.

```bash
python3 -c "from attackcti import attack_client; c=attack_client(); print([t['name'] for t in c.get_enterprise_tactics()])"
```
**Overview:** Lists attacker goals in the Enterprise matrix.

```bash
python3 -c "from attackcti import attack_client; c=attack_client(); print([t['name'] for t in c.get_enterprise_techniques()[:5]])"
```
**Overview:** Displays a small example of documented attacker methods.

```bash
python3 -c "from attackcti import attack_client; c=attack_client(); print(len(c.get_enterprise_relationships()))"
```
**Overview:** Counts recorded relationships between ATT&CK objects.

```bash
deactivate
```
**Overview:** Exits the isolated Python environment.

**What I learned:** Structured Threat Information Expression (STIX) describes threat intelligence. [Trusted Automated Exchange of Intelligence Information (TAXII)](https://wiki.oasis-open.org/cti/) exchanges it. Record the ATT&CK version and separate public reports from local evidence.

[ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/) · [ATT&CK Python Client](https://attackcti.com/playground/2-Collect_Matrix_Specific_Functions.html)

### 3. MITRE Cyber Analytics Repository – Find detection ideas

**What is the Cyber Analytics Repository?** A collection of example analytics that helps analysts understand what activity to look for and which data is required.

```bash
xdg-open https://car.mitre.org/analytics/by_technique
```
**Overview:** Opens the public detection catalog by technique.

```bash
git clone --depth 1 https://github.com/mitre-attack/car.git ~/car-reference
```
**Overview:** Downloads the public analytic definitions for offline reading. Skip this if the folder already exists.

```bash
grep -Ril 'T1059' ~/car-reference/analytics
```
**Overview:** Lists analytic files referencing command and scripting behavior.

```bash
CAR_FILE="$HOME/car-reference/analytics/CAR-2013-07-005.yaml"
```
**Overview:** Selects a published analytic definition for review.

```bash
grep -nEi 'EventCode|EventID|Event ID' "$CAR_FILE"
```
**Overview:** Searches the selected rule for event identifiers, if present.

**What I learned:** Identify the behavior, check the available logs and review the detection. A match needs investigation.

[Public Cyber Analytics Repository](https://github.com/mitre-attack/car)

### 4. MITRE D3FEND – Research defensive methods

**What is MITRE D3FEND?** A knowledge graph that connects security countermeasures with relevant behaviors and artifacts.

```bash
xdg-open https://d3fend.mitre.org/
```
**Overview:** Opens the defensive technique matrix.

```bash
curl -fsSL 'https://d3fend.mitre.org/api/offensive-technique/attack/T1059.001.json' | jq 'keys'
```
**Overview:** Retrieves a public technique reference and inspects the JavaScript Object Notation fields.

```bash
curl -fsSL 'https://d3fend.mitre.org/api/offensive-technique/attack/T1059.001.json' |
  jq -r '[.off_to_def.results.bindings[]? | .def_tech_label.value // empty] | unique[]'
```
**Overview:** Lists related defensive techniques returned by the web service.

```bash
curl -fsSL 'https://d3fend.mitre.org/api/technique/d3f:ProcessSpawnAnalysis.json' |
  jq -r '[.def_to_off.results.bindings[]? | .def_artifact_label.value // empty] | unique[]'
```
**Overview:** Lists related artifacts from an example process-monitoring technique, where available.

**What I learned:** ATT&CK describes behaviors, the Cyber Analytics Repository provides detection ideas and D3FEND identifies defenses. An empty result does not prove a defense is unavailable.

[D3FEND application programming interface documentation](https://next.d3fend.mitre.org/api-docs/)

### 5. ATT&CK Navigator – Compare documented threat hunts

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```
**Overview:** Opens the interactive matrix in your browser.

1. Create an Enterprise layer for each investigation.
2. Select only the techniques supported or considered in the hunt.
3. Assign the same score per mapped technique, such as 10.
4. Under **Create Layer from Other Layers**, combine the scores.

#### Combine layer scores

```text
a+b
```
**Overview:** Adds the technique scores from two existing layers. Use the actual yellow layer variables shown in Navigator.

**What I learned:** A high score means the technique was mapped in more hunts, not that it was confirmed malicious. Use the full context and evidence before prioritizing detections.

[My 10-hunt correlation, ready-made JavaScript Object Notation (JSON) layers and manual guide](../../threat-hunt/proactive-threat-hunt-correlation/README.md)

#### Capture a training screenshot in Kali (Xfce)

```bash
xfce4-screenshooter -f -d 10 -s ~/navigator_example.png
```
**Overview:** Takes a full-screen screenshot after ten seconds.

```bash
xdg-open ~/navigator_example.png
```
**Overview:** Opens the saved screenshot. Check it for sensitive information before sharing.

### 6. Windows – Understand telemetry and check visibility

Use an authorized Windows virtual machine for the following read-only checks.

| Source | What I learned |
|---|---|
| Windows Security and System Monitor | Record selected process and system activity when configured. |
| Event Tracing for Windows (ETW) | Provides event tracing from many operating system and application providers. |
| Kernel callbacks | Can notify a security driver about supported operating system activity. |
| Native application programming interface and system calls | Connect application requests to lower-level operating system services. |
| Processor model-specific registers and kernel thread structures | Help explain how system transitions and threads are represented; definitions are not proof of runtime behavior. |
| Network Driver Interface Specification (NDIS) and Windows Filtering Platform | Support observing and filtering network traffic at different levels. |
| File-system minifilters | Observe or filter selected file operations. |
| Antimalware Scan Interface (AMSI) | Allows integrated applications to submit content for malware scanning. |
| User-mode instrumentation | Can observe inputs to Windows functions without proving all activity is captured. |

#### Research operating-system definitions from Kali

```bash
curl -fsSL 'https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/include/asm/msr-index.h' | grep -w MSR_EFER
```
**Overview:** Reads a published example of a processor register definition, without reading or modifying the running central processing unit.

```bash
curl -fsSL 'https://learn.microsoft.com/en-us/windows/win32/fwp/' | grep -i 'filtering' | sed 's/<[^>]*>//g'
```
**Overview:** Searches public Windows network-filtering documentation for a keyword.

#### Connect to your authorized Windows virtual machine

Run from Kali:

```bash
xfreerdp3 /v:LAB_WINDOWS_IP /u:LAB_USER /dynamic-resolution
```
**Overview:** Opens a Remote Desktop Protocol connection. Replace the placeholders with the authorized virtual machine’s Internet Protocol address and username. Enter the password when prompted.

#### Read Windows logs (PowerShell)

##### Check event log availability

```powershell
Get-WinEvent -ListLog '*Sysmon*' | Select-Object LogName, RecordCount
```
**Overview:** Checks whether a Sysmon event channel is present and has records.

```powershell
Get-WinEvent -ListLog 'Security','Microsoft-Windows-Sysmon/Operational' |
    Select-Object LogName, IsEnabled, RecordCount, LogMode, MaximumSizeInBytes
```
**Overview:** Checks if each log is enabled, its record count, retention mode and maximum size. Missing or inaccessible channels may report an error.

##### Review Windows event logs

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = (Get-Date).AddHours(-1)
} -MaxEvents 10 | Select-Object TimeCreated, Id, Message
```
**Overview:** Reviews recent Sysmon process-creation events, if collected.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4688
    StartTime = (Get-Date).AddHours(-1)
} -MaxEvents 10 | Select-Object TimeCreated, Id, Message
```
**Overview:** Reviews the Windows Security process-creation audit records, if enabled and authorized. Command-line logging requires additional configuration.

```powershell
Get-WinEvent -ListProvider '*Kernel*' | Select-Object Name
```
**Overview:** Lists available kernel-related event providers. A listed provider does not prove that events are collected.

#### Inspect Windows defensive components

##### Check a PowerShell file path

```powershell
$dll = "$env:SystemRoot\System32\amsi.dll"
```
**Overview:** Sets the path variable before using it.

```powershell
Test-Path -LiteralPath $dll
```
**Overview:** Confirms the file exists. Continue only if the result is `True`.

```powershell
Get-Item "$env:SystemRoot\System32\amsi.dll"
```
**Overview:** Checks the installed antimalware scanning library.

```powershell
Get-AuthenticodeSignature "$env:SystemRoot\System32\amsi.dll"
```
**Overview:** Examines the file's digital signature.

##### Check library function names

```powershell
[Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$env:SystemRoot\System32\amsi.dll")) -cmatch 'AmsiInitialize'
```
**Overview:** Checks whether a documented function name appears in the dynamic-link library's binary text; this does not prove export, invocation or scan results.

```cmd
dumpbin /exports %SystemRoot%\System32\amsi.dll | findstr Amsi
```
**Overview:** Lists matching exported names. Requires the Visual Studio Developer Command Prompt; it is not a standard Command Prompt or PowerShell command.

```powershell
fltmc filters
```
**Overview:** Lists currently attached file-system minifilter drivers. Use an authorized elevated prompt if required.

```powershell
Get-NetAdapterBinding | Select-Object Name, DisplayName, Enabled
```
**Overview:** Lists network adapter components and their binding status; this is an inventory, not a detection test.

**What I learned:** Check the time range, permissions and logging settings before treating an empty result as evidence.

[Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Windows process auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation) · [Antimalware Scan Interface documentation](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) · [Filter Manager](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-concepts) · [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/)

### 7. Anaconda Prompt – Prepare Python and Frida

**What is Anaconda?** A Python distribution that includes Conda, a tool for managing software packages and separate workspaces. Anaconda Prompt is a Windows command-line window configured to use Conda.

**Example:** Keep Frida and its Python requirements in a separate workspace to prevent conflicts with other projects.

#### Check the existing environment

On Windows, open **Start → Anaconda Prompt**. A prompt beginning with `(base)` means the default Conda environment is active. Run each command separately:

| Command | Overview |
|---|---|
| `conda --version` | Displays the Conda version. |
| `conda info --envs` | Lists environments; the asterisk marks the active one. |
| `conda activate base` | Switches to the default environment, if needed. |
| `python --version` | Displays the active Python version. |
| `where python` | Locates Python executables on the current command path. |
| `conda list` | Lists packages in the active environment. |
| `python -m pip show frida-tools` | Checks whether Frida's command-line tools are installed. |
| `where frida` | Locates the Frida executable on the command path. |
| `frida --version` | Displays the installed Frida version. |

If Frida already works in the existing environment, skip the installation below and continue to the Frida exercise.

#### Optional – Set up a separate practice environment

Only install software in your own or approved lab virtual machine. Run the following commands in order if a new environment is needed:

| Command | Overview |
|---|---|
| `conda create -n detection-lab python=3.11 pip` | Creates a workspace with Python and pip. Confirm the package plan when prompted. |
| `conda activate detection-lab` | Activates the new workspace. |
| `python -m pip install frida-tools` | Installs Frida's command-line tools into the active workspace. |
| `frida --version` | Verifies that Frida is available. |
| `conda deactivate` | Leaves the environment after you finish using Frida. |

**What I learned:** Use Anaconda Prompt for Python tools, PowerShell for Windows commands and a separate Command Prompt for benign tests. Keep the Frida environment active.

[Conda getting started](https://docs.conda.io/projects/conda/en/stable/user-guide/getting-started.html) · [Frida installation](https://frida.re/docs/installation/)

### 8. Frida – Observe benign application activity

**What is Frida?** A dynamic instrumentation toolkit that can observe function calls in a running process. This independent practice uses only your own disposable Command Prompt window and a harmless text file. Do not instrument security software, third-party processes or sensitive sessions.

#### Step 1 – Start your test process

In Windows PowerShell:

```powershell
Start-Process cmd.exe -PassThru | Select-Object Id
```
**Overview:** Opens Command Prompt and displays its process identifier. Keep that test window open.

![Sanitized test-process launch](screenshots/01_test_process_creation.png)

**Figure 01:** Harmless Command Prompt launch; the temporary process identifier is hidden.

In the newly opened Command Prompt:

```cmd
echo detection-engineering-demo>"%TEMP%\telemetry-demo.txt"
```
**Overview:** Creates a harmless text file owned by the lab user.

#### Step 2 – Prepare a telemetry script

In PowerShell:

```powershell
notepad "$env:USERPROFILE\telemetry-demo.js"
```
**Overview:** Opens the JavaScript file for editing.

Paste and save the code below, or download the [ready-to-use demo script](scripts/telemetry-demo.js):

```javascript
// Monitor harmless process and file requests without modification.
// Find a Windows function using the installed Frida version.
function findApi(name) {
    // Defines a helper that accepts a Windows function name.
    return typeof Module.getExportByName === 'function'
    // Checks whether the older Frida lookup method is available.
        ? Module.getExportByName('kernel32.dll', name)
        // Finds the function in kernel32.dll using the older method.
        : Process.getModuleByName('kernel32.dll').getExportByName(name);
        // Otherwise, finds it using the newer Frida method.
}
// Ends the function lookup helper.

// Log the command line when the test program is launched.
Interceptor.attach(findApi('CreateProcessW'), {
    // Attaches a monitor to the process-creation function.
    onEnter(args) {
        // Runs this code when the function is called.
        if (args[1].isNull()) return;
        // Skips logging if the command-line pointer is null.
        const command = args[1].readUtf16String();
        // Reads the command line as Windows Unicode text.
        if (command && /hostname\.exe/i.test(command)) {
            // Checks for the test executable name.
            console.log('Process command: ' + command);
            // Prints the matching command line in the Frida console.
        }
        // Ends the command filter.
    }
    // Ends the process-call handler.
});
// Completes registration of the process monitor.

// Log the demo file path and requested access rights.
Interceptor.attach(findApi('CreateFileW'), {
    // Monitors the function that creates or opens a file.
    onEnter(args) {
        // Runs this code when the function is called.
        if (args[0].isNull()) return;
        // Skips logging if the file-name pointer is null.
        const file = args[0].readUtf16String();
        // Reads the file path as Windows Unicode text.
        if (file && file.toLowerCase().endsWith('telemetry-demo.txt')) {
            // Checks the end of the file path, ignoring letter case.
            console.log('Demo file: ' + file);
            // Prints the matching file path.
            console.log('Requested access: 0x'
            // Starts the message with a hexadecimal access label.
                + args[1].toUInt32().toString(16));
                // Displays the requested access flags in hexadecimal.
        }
        // Ends the file-name filter.
    }
    // Ends the file-call handler.
});
// Completes registration of the file monitor.
```
**Overview:** Logs a benign process command and requested access to the demo file. It does not alter the function arguments or disable any security control. The function lookup supports both Frida 16 and newer versions.

#### Step 3 – Attach to the test process

Open an Anaconda Prompt or Command Prompt with Frida installed:

```cmd
frida --version
```
**Overview:** Displays the installed Frida version.

```cmd
frida -p PID -l "%USERPROFILE%\telemetry-demo.js"
```
**Overview:** Attaches Frida to the process identifier from Step 1 and loads the monitoring script. Replace `PID` with your own test process identifier.

#### Step 4 – Generate harmless telemetry

In the monitored Command Prompt window:

```cmd
hostname.exe
```
**Overview:** Starts a benign process; observe its command string in Frida.

```cmd
type "%TEMP%\telemetry-demo.txt"
```
**Overview:** Reads the demo file; observe the requested file access value in Frida.

Type `exit` in the Frida prompt to detach after the exercise.

**What I learned:** Process creation and file activity use different function inputs. A recorded request describes requested activity, not necessarily a successful operation. Corroborate with Sysmon or other enabled Windows event logs.

[Frida JavaScript application programming interface](https://frida.re/docs/javascript-api/) · [Windows process creation application programming interface](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) · [Windows file application programming interface](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)

### 9. Static and dynamic analysis – Verify observed behavior

**What is static analysis?** Examining a file without opening or running the program.

**Example:** An analyst checks a file's fingerprint (hash) and readable text to learn what it may contain. This does not prove what it does when run.

**What is dynamic analysis?** Observing what a program actually does when it runs in an authorized, isolated practice environment, or reviewing its recorded activity.

**Example:** An analyst reviews records from a harmless program to see which files it opens and which libraries it loads.

**Practice result:** I compared library-load records in Splunk and Sysmon, practiced Process Monitor filtering and restored a working Ghidra debugger session after fixing dependencies.

#### Step 1 – Inspect a known benign Windows program

```powershell
Get-Item "$env:SystemRoot\System32\notepad.exe" | Select-Object Name, Length, FullName
```
**Overview:** Checks the file's name, size and location without starting it.

```powershell
Get-FileHash "$env:SystemRoot\System32\notepad.exe" -Algorithm SHA256
```
**Overview:** Calculates the file's 256-bit Secure Hash Algorithm fingerprint for identification.

For static inspection in Ghidra, import a benign program you control into a non-shared project. Review its file header and imported libraries. A listed import does not prove that the library was loaded during a specific execution.

#### Step 2 – Review recorded image-load events

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=7} -MaxEvents 20 | Select-Object TimeCreated, Id, Message
```
**Overview:** Reviews recent recorded library loads, if image-load logging is enabled.

In Splunk, replace the example index with your own authorized Windows event index and use a benign program that has actually been observed in your environment:

```spl
index=your_windows_index EventCode=7 Image="*notepad.exe"
| table _time Computer Image ImageLoaded ProcessId
```
**Overview:** Lists a program's recorded library loads and process identifiers.

**Evidence check:** Match the computer, time, process and library. Use the Globally Unique Identifier (GUID) when available. Splunk may contain the same System Monitor record, not independent evidence. Missing results may reflect a logging gap.

#### Step 3 – Observe benign activity with Process Monitor

1. Open [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon).
2. Stop capture with `Ctrl + E` if active; clear the displayed capture with `Ctrl + X` in the disposable practice session.
3. Open filters with `Ctrl + L`. Include the process name of a benign program you control and the **Load Image** operation.
4. Enable process and thread activity, start capture, and open the benign program.
5. Stop capture. Review the library path and operation rather than relying on the file name alone.

**What I learned:** File access and library loading are different. My Process Monitor filter did not establish a matching load; System Monitor records and later debugger observations supplied the evidence.

### 10. Ghidra debugger setup and troubleshooting

[Open the illustrated Ghidra Windows debugger setup guide](../../troubleshooting/detection-engineering/detection-engineering-cheat-sheet/debugger-setup.md) for Python version compatibility, offline dependencies, the Windows debugger engine and connection verification.

**What I accomplished:** Resolved an interpreter shortcut, incompatible Python package, missing debugger engine path and missing compatibility dependency. Verified successful package imports and a connected 64-bit Windows debugger session with a loaded-module view.

### 11. Regsvr32 – Classify defensive observables with Summiting the Pyramid

**Objective:** Evaluate the reliability of host and network evidence before designing a detection for [MITRE ATT&CK T1218.010 – Regsvr32](https://attack.mitre.org/techniques/T1218/010/).

**What is Regsvr32?** A legitimate Windows utility used to register or unregister software components. Unexpected use warrants investigation, but the utility's presence alone does not establish malicious activity.

**What is an observable?** A detail recorded by a security sensor, such as a process relationship, a library load, a file fingerprint or a network connection.

#### Step 1 – Understand the scoring model

The number describes the type of observable; the letter describes the source of evidence.

| Level | Plain-language explanation |
|---:|---|
| 1 | Temporary or exact values, such as a file fingerprint or IP address. |
| 2 | Details associated with externally supplied tools or artifacts. |
| 3 | Details associated with existing system tools or the organization's environment. |
| 4 | Behavior shared by some implementations of a technique. |
| 5 | Essential behavior shared by every implementation of a technique. |

| Model | Code | Meaning |
|---|---|---|
| Host | A | Application-level evidence |
| Host | U | User-mode operating system evidence |
| Host | K | Kernel-mode operating system evidence |
| Network | H | Protocol header evidence |
| Network | P | Protocol payload evidence |

**Example:** An exact file hash is a Level 1 observable. A general behavior observed across several implementations may be Level 4. The letter depends on the actual sensor that records the evidence.

#### Step 2 – Review host and network telemetry

##### Host-based evidence

| Data source | What to review |
|---|---|
| Windows Security Event ID 4688 or Sysmon Event ID 1 | Process creation, parent process and available command-line information. |
| Sysmon Event ID 7 | Recorded library loads; review path, signature and process context when available. |
| Sysmon Event ID 11 | File creation and target path; obtain an actual file hash from authorized evidence rather than assuming this event contains one. |
| Sysmon Event ID 3 / endpoint network telemetry | The process associated with a network connection, when collection is enabled. |
| AMSI-integrated application telemetry | Available script content and security observations; visibility depends on the application. |

**Example:** A software installer may legitimately register a component. Review its parent process, expected installation activity and supporting records before treating that event as suspicious.

##### Network-based evidence

| Zeek log | What to review |
|---|---|
| `conn.log` | Source and destination addresses, ports, timing and connection metadata. |
| `http.log` | Observed HTTP method, URI, user-agent and other available HTTP metadata. |
| `dns.log` | DNS queries and answers. |
| `files.log` / authorized packet capture | Available file metadata or captured content, subject to configuration and visibility. |

**Example:** A connection to a known suspicious address is useful intelligence, but it is not enough on its own to identify the originating application or confirm an incident.

#### Step 3 – Investigate and validate the evidence

**What does this mean?** Gather clues, compare the collected evidence and decide whether the computer's activity is normal or needs further investigation.

**Helpful distinction:** [Static analysis and dynamic analysis](#9-static-and-dynamic-analysis--verify-observed-behavior) explain the difference between examining a file and observing its behavior.

1. **Check the records:** Make sure you have records for the right computer and time.
2. **Check the program:** Find out what started it and whether that is normal.
3. **Compare the clues:** Match the computer's activity with its network activity at the same time.
4. **Score the clues:** Use the pyramid to describe how dependable each clue is. Write down why.
5. **Record your conclusion:** Normal activity, needs investigation or not enough information.

**Example:** A program starts unexpectedly and a network connection is recorded shortly afterward. Check whether an approved software update was running. If the records explain the activity, it may be normal. If not, investigate further.

**How to read a score:** In `4K`, the **4** explains what kind of clue it is; the **K** tells you where the clue was recorded.

The following simplified examples illustrate the score format. The actual score depends on the behavior and the sensor recording it.

| Score | Example clue | Simple explanation |
|---|---|---|
| 4K | A system-level record of a recurring program-start pattern. | Level 4: seen in some versions of a technique. K: recorded at the operating system's core (kernel). |
| 4U | A recurring software function call recorded by a user-mode sensor. | Level 4: shared by some versions. U: recorded in the part of the system where applications run. |
| 1K | An exact file fingerprint recorded by a kernel-level sensor. | Level 1: identifies one particular file. K: recorded at the operating system's core. |
| 3K | A kernel-level record involving an existing Windows utility. | Level 3: relates to software already available on the computer. K: kernel-level evidence. |
| 2K | A kernel-level record of a recognizable characteristic of an externally supplied tool. | Level 2: relates to a particular tool brought into the environment. K: kernel-level evidence. |
| 1H | A specific network address and port. | Level 1: identifies one particular connection destination. H: network header information. |
| 4H | A recognized network protocol operation associated with some versions of a technique. | Level 4: describes recurring behavior. H: protocol header information. |
| 4P | A recognizable document structure in a network response associated with some versions of a technique. | Level 4: describes a shared pattern. P: the content carried in the network message. |
| 1P | A specific domain name in a DNS request. | Level 1: identifies one particular name. P: the name is within the DNS question section. |

**Remember:** The number is about the reliability of the clue for detection; the letter is about where the clue is recorded. Neither one alone confirms an attack.

**Evidence check:** Network records show connections but may not name the originating program. Compare network records with the computer's records. Some website content may be missing or unreadable. PowerShell's script log only describes PowerShell scripts, not every type of script.

**What I learned:** A higher score means the clue is generally more dependable for detection. It does not mean an incident is confirmed. Check several clues together before deciding. This is a study example, not a tested detection or a confirmed incident.

**References:** [MITRE Summiting the Pyramid scoring levels](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/) · [MITRE Regsvr32 detection strategy](https://attack.mitre.org/detectionstrategies/DET0282/) · [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) · [Zeek log guidance](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html)

### 12. Potentially Unwanted Application (PUA) – Investigate recorded evidence

**Objective:** Use Splunk and Ghidra to examine suspicious software activity without running the sample again.

**What is a PUA?** Software that may not be welcome on a computer because it behaves in undesirable ways, such as displaying unwanted advertisements or installing additional software. A PUA alert is a reason to investigate, not automatically proof of malware.

**What is CreateRemoteThread?** A Windows function that allows one running program to create a thread (a unit of work) inside another running program.

**Example:** An approved diagnostic tool may inspect a running program. Investigate unexpected program interactions. A function name alone does not prove injection.

**What is a DLL?** A Dynamic-Link Library is a file containing reusable code that a program can use. For example, multiple Windows applications can use a library to perform common tasks. A newly created DLL is not automatically malicious.

#### Step 1 – Set the investigation period

Open Splunk Search & Reporting and select the time range relevant to the alert. Start with authorized Windows logs. The following are reusable defensive search examples, not course-specific queries or answers. Use only indexes you are permitted to access and narrow the time range before searching.

#### Step 2 – Review process and network records

```spl
index=* (EventCode=1 OR EventID=1)
| table _time host Image OriginalFileName
```
**Overview:** Lists recorded program starts, their paths and available original filename metadata. If the metadata is blank, record the observed name from the path rather than guessing.

```spl
index=* (EventCode=3 OR EventID=3)
| stats count by Image DestinationIp DestinationPort
```
**Overview:** Groups recorded network connections by program, destination address and port. This helps an analyst review which destinations are associated with a program.

**Example:** If a program appears in a download folder and has unexpected network connections, review its records together. Frequent connections alone do not establish a malicious callback.

#### Step 3 – Review cross-process activity

```spl
index=* (EventCode=8 OR EventID=8)
| table _time host SourceImage TargetImage
```
**Overview:** Displays recorded remote-thread events and their source and target programs. Compare the results with known administrative and diagnostic activity.

In Ghidra, open a non-shared project using an authorized static-analysis file. Review **Symbol Tree → Imports** to see functions referenced by the file without executing it. An imported function indicates possible capability; the recorded events help determine what activity actually occurred.

**Why it matters:** A Sysmon Event ID 8 record describes remote-thread creation, but does not independently identify the exact API called. Static imports provide additional context, not proof of successful execution.

#### Step 4 – Review file activity

```spl
index=* (EventCode=11 OR EventID=11)
| search TargetFilename="*.dll"
| table _time host Image TargetFilename
```
**Overview:** Lists recorded DLL file creation events, including the program associated with the event and the created file path.

**Evidence check:** File creation and library loading are different events. Review Sysmon Event ID 7 for recorded library loads if available. A file written to disk does not establish that its code ran.

#### Step 5 – Document the findings

| Evidence | What it tells the analyst |
|---|---|
| Process creation | Which program started and where it was located. |
| Network connection | Which destination was contacted. |
| Remote-thread activity | Which programs were involved in recorded cross-process activity. |
| Static imports | Which Windows functions the file may use. |
| File creation / library load | Which files were created or recorded as loaded. |

**What I learned:** I compared process, network and remote-thread records in Splunk with static imports in Ghidra. Use several clues to explain activity. This is a study exercise, not a production incident or independently validated rule.

**References:** [Microsoft Defender PUA guidance](https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus) · [Windows CreateRemoteThread documentation](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createremotethread) · [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)

### 13. Suspicious DLL activity – Investigate Windows registry changes

**Objective:** Use recorded library-load and registry events to understand unexpected software activity without running a suspicious file or changing the registry.

**What is the Windows registry?** A database that stores Windows and application settings. For example, it stores information about which program should open a particular type of file.

**What is a file association?** A setting that connects a file type to a program. For example, opening a text file normally starts the user's preferred text editor.

**What is Microsoft Management Console (MMC)?** A Windows tool that provides a common interface for administrative tools such as Event Viewer. An unexpected change to an administrative setting warrants investigation.

#### Step 1 – Identify the program that loaded a library

Set the investigation time range in Splunk and use authorized Windows logs.

```spl
index=* (EventCode=7 OR EventID=7)
| table _time host Image ImageLoaded
```
**Overview:** Displays recorded library loads, the computer involved, the program that loaded the library and the library path.

**Example:** If an ordinary program loads an unexpected library, verify the library's location and whether the behavior is normal. A library load by itself does not prove malicious intent.

#### Step 2 – Review registry change records

```spl
index=* (EventCode=13 OR EventID=13)
| stats count by Image TargetObject
```
**Overview:** Groups recorded registry value changes by program and registry location. Narrow the time range to the relevant activity if the search returns too many results.

| Field | Simple explanation |
|---|---|
| `_time` | When the recorded activity occurred. |
| `Image` | The program associated with the event. |
| `TargetObject` | The registry location and value name recorded in the event. |
| `Details` | The newly recorded value data, when available. |

**Evidence check:** Event ID 13 records a new value, not necessarily the previous one. Compare events in time order and with an approved baseline. A later change does not prove remediation.

#### Step 3 – Verify the original record and known-good configuration

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=13} -MaxEvents 5 | ForEach-Object { $_.ToXml() }
```
**Overview:** Retrieves up to five recent local registry-value events in XML format. This is a read-only way to inspect structured event data instead of relying on a rendered message.

```powershell
cmd /c ftype
```
**Overview:** Lists the current Windows file-type associations without modifying the associations. Compare an authorized known-good configuration with the recorded evidence, not with a guessed value.

**Why check both?** A historical record shows what was observed in the past. The current configuration shows what is configured now. Historical and current configurations may differ.

#### Step 4 – Document the findings

| Evidence | What I learned |
|---|---|
| Library-load records | Identified the program associated with an unexpected library. |
| Registry-change records | Reviewed changes in time order and distinguished earlier and later values. |
| Local event lookup | The specific historical record was not available on the current VM; the historical Splunk records remained useful. |
| File-association check | Verified the current legitimate configuration using a read-only Windows command. |
| Event message formatting | Text displayed by an event viewer can differ from the original data. |

**What I learned:** Compare records and a known-good baseline. Displayed error text can be a formatting artifact. Preserve evidence and document gaps; this study did not establish credential theft or a production incident.

**References:** [Microsoft Sysmon event descriptions](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) · [Windows event message formatting](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-identifiers) · [Windows error codes](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-)

### 14. Process injection and memory protection – Correlate static and recorded evidence

**Objective:** Review a suspicious executable's identity, process relationships and memory-related evidence using an isolated training environment.

**What is process injection?** A technique that places unwanted code inside another running program. An analyst should investigate unexpected interactions between programs.

**What is Asynchronous Procedure Call (APC) injection?** A technique that misuses Windows' task-scheduling mechanism to run unwanted code inside another program.

**What is the Data Protection Application Programming Interface (DPAPI)?** A Windows feature that helps applications protect sensitive information, such as saved credentials. Unusual access to protected data warrants investigation.

**What is VirtualProtectEx?** A Windows function that changes what another program is allowed to do with a portion of its memory.

**Example:** Like changing a document from editable to read-only. Malware can misuse this capability; the function name alone does not prove an attack.

**What is a decompiler?** A tool that translates compiled program instructions into more readable code without running the program.

**Example:** Ghidra can show the logic of a simple calculator so an analyst can understand how it adds two numbers.

#### Step 1 – Prepare a separate investigation folder

Use an isolated, authorized analysis environment. The following commands use a generic training file name; replace it with your authorized file.

```bash
mkdir -p ~/Malware-Analysis/Example_Investigation
```
**Overview:** Creates the investigation folder.

```bash
cd ~/Malware-Analysis/Example_Investigation
```
**Overview:** Opens the investigation folder.

![Kali terminal: creating and opening a dedicated investigation folder](screenshots/memory-investigation/01_create_investigation_folder.png)

```bash
pwd
```
**Overview:** Displays the current folder path.

```bash
ls -lh
```
**Overview:** Lists files and readable file sizes.

```bash
file sample.exe
```
**Overview:** Identifies the file type and architecture.

![File type identification command with sample details withheld](screenshots/memory-investigation/03_file_type_workflow.png)

**Screenshot:** File format identification; sample details withheld.

```bash
sha256sum sample.exe
```
**Overview:** Generates the file fingerprint for evidence tracking.

![SHA-256 command with identifying fingerprint withheld](screenshots/memory-investigation/04_sha256_workflow.png)

**Screenshot:** Fingerprint generation; original fingerprint withheld.

#### Step 2 – Review static file information

```bash
ghidra
```
**Overview:** Opens the static analysis tool.

1. Create a non-shared project and import the authorized file.
2. Use the default analysis settings; do not execute the sample.
3. Review imported function names and general file information.
4. Record relevant observations and compare documented memory permissions with the official Windows reference.

![Ghidra Symbol Tree: imported Windows functions, including VirtualProtectEx](screenshots/memory-investigation/10_ghidra_virtualprotectex_import.png)

**Overview:** An import list shows functions a program may use, not proof of execution.

| Memory permission example | Meaning |
|---|---|
| `PAGE_NOACCESS` | Access is blocked. |
| `PAGE_READONLY` (`0x02`) | Memory can be read, not modified. |
| `PAGE_READWRITE` | Memory can be read and modified. |
| `PAGE_EXECUTE_READ` (`0x20`) | Memory can be read and run as code, but not modified. |

**Note:** Older Windows XP and Windows Server 2003 require the relevant service pack for this permission in [file mapping](https://learn.microsoft.com/en-us/windows/desktop/api/WinBase/nf-winbase-createfilemappinga).

**Evidence check:** Imports describe possible capabilities. A static setting describes intended behavior, not necessarily successful execution.

#### Step 3 – Review process relationships in Splunk

Set the incident time range and search authorized System Monitor records.

```spl
index=* (EventCode=1 OR EventID=1)
| table _time host Image ParentImage CurrentDirectory
```
**Overview:** Finds program starts, their parent programs and working folders.

| Field | Meaning |
|---|---|
| `Image` | The executable that started. |
| `ParentImage` | The program that launched it. |
| `CurrentDirectory` | The program's working folder at startup. |

```spl
index=* "sample.exe"
| stats count by sourcetype EventCode
```
**Overview:** Groups recorded activity by log type and event number.

| System Monitor event | Meaning |
|---|---|
| Event ID 1 | Program started. |
| Event ID 7 | Library or image loaded. |
| Event ID 10 | One program accessed another program. |
| Event ID 13 | A registry value changed. |

**Evidence check:** Process access records do not directly establish the memory protection applied. A missing record is not proof that activity never occurred.

#### Step 4 – Compare evidence and document limitations

| Evidence | What I learned |
|---|---|
| File type and fingerprint | Verified the identity of the file in Kali and Ghidra. |
| Static analysis | Reviewed imported functions and compared a documented memory permission with Microsoft's reference. |
| Process creation records | Identified the parent program and working folder. |
| System Monitor event summary | Identified available event types and gaps in memory-related visibility. |
| System Informer memory view | Learned to distinguish a program's own memory permissions from evidence of activity in another program. |
| Interactive Disassembler (IDA) | Imported the executable for additional static inspection. |

**What I learned:** Use static analysis to identify possible behavior and recorded events to validate what actually happened. A memory permission alone does not prove successful injection or access to protected data. Document what is observed, what is inferred, and what remains unverified.

**References:** [Microsoft VirtualProtectEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotectex) · [Windows memory protection constants](https://learn.microsoft.com/en-us/windows/win32/memory/memory-protection-constants) · [Microsoft data protection](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) · [MITRE ATT&CK Asynchronous Procedure Call Injection](https://attack.mitre.org/techniques/T1055/004/) · [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)

### 15. Suspicious DLL loading and thread activity – Correlate static and recorded evidence

**Objective:** Investigate an unexpected Dynamic-Link Library (DLL) using Ghidra and Splunk. Separate static clues, recorded process activity and conclusions that still require evidence.

**What is a thread?** A unit of work inside a running program. A program can have several threads working at the same time.

**What is thread context?** The saved information the operating system uses to keep track of a thread's work. Unexpected changes to this information can warrant investigation, but legitimate debuggers and diagnostic tools may also interact with threads.

**Example:** An ordinary application loads a library that is not expected in its approved configuration. The analyst checks the library's identity and the application's recorded activity before deciding whether to escalate.

#### Step 1 – Examine the DLL without executing it

Use a disposable, authorized analysis VM. Keep the original evidence unchanged.

1. Launch Ghidra, create a non-shared project and import an authorized DLL as a Portable Executable (PE).
2. Confirm the detected architecture and record the file's SHA-256 fingerprint, format and import summary.
3. Use CodeBrowser and the default static analysis options; do not run the suspect file.
4. Review **Symbol Tree → Imports**, **Exports** and **Functions**. Distinguish documented API names from compiler helper routines and automatically generated `FUN_...` labels.

**Evidence check:** An imported API shows that a file references a capability. An export, entry point or generated function name does not by itself identify the suspicious behavior. Even code observed by a decompiler is not proof that it executed. Record the observation in context rather than treating a familiar function name as the conclusion.

#### Step 2 – Identify recorded DLL loads in Splunk

Use an authorized index and the investigation time picker. Sysmon Event ID 7, when collected, records loaded images.

```spl
index=* (EventCode=7 OR EventID=7)
| stats count min(_time) as first_seen max(_time) as last_seen by host Image ImageLoaded
| convert ctime(first_seen) ctime(last_seen)
```
**Overview:** Groups recorded image loads by computer, executable and library path. First and last seen refer only to the selected time range and available logs.

| Field | Plain-language meaning |
|---|---|
| `Image` | Program that loaded the library. |
| `ImageLoaded` | Path of the loaded library. |
| `ProcessGuid` | Process identifier useful for correlating related Sysmon records when present. |
| `Signed` / `SignatureStatus` | Recorded signature information, if available. |

**Detection idea:** Review unexpected DLL loading by otherwise legitimate applications. Compare the library's location, publisher, signature, frequency and approved software baseline. An unusual load is an investigation lead, not proof of process injection.

#### Step 3 – Review supporting host telemetry

| Event ID | Sysmon event name | Defensive purpose | Limitation |
|:---:|---|---|---|
| **1** | Process Create | Identify the process and launch context. | Does not record every action. |
| **7** | Image Load | Identify the loading process and library. | Requires collection; a load is not proof of malicious behavior. |
| **8** | CreateRemoteThread | Review recorded thread creation across processes. | Does not identify the exact called API or establish malicious intent. |
| **10** | Process Access | Review recorded process interactions. | Does not directly establish thread-context changes or memory permissions. |

##### Windows API names – static-analysis reference

**What is CreateRemoteThread?** A Windows function that starts a new task inside another running program. The task is called a thread.

**Example:** An approved diagnostic tool may start a diagnostic task inside a test application to collect information while the application is running.

**What is OpenProcess?** A Windows function that requests access to a running program. The granted permissions determine what the requesting program is allowed to do.

**Example:** A system-monitoring application may request access to another program to inspect its status. Obtaining permission does not mean the program has been changed.

**What is SetThreadContext?** A Windows function that changes saved information about a program's thread, such as its current working state. It does not restart the thread by itself.

**Example:** A developer investigating an error in an approved test application may adjust the saved state of a paused task while debugging. The change alone does not mean the task resumed.

**Important:** The documented API names support general defensive interpretation and do not represent an event-to-API mapping, a complete sample import list, or evidence of execution. Sysmon event names and imported function names are different kinds of evidence.

Compare available events on the same host and within a relevant period. Where available, use process GUIDs and source/target relationships rather than assuming a reused process ID or a similar timestamp identifies the same activity. Inspect the original event fields before building a production detection.

#### Step 4 – Validate the detection hypothesis

| Check | What I learned |
|---|---|
| Static file identity and imports | Determine what the file references; distinguish possible capabilities from observed activity. |
| Library-load records | Identify which program was recorded loading a library. |
| Thread-related observations | Distinguish creating a thread from changing its saved state; the two are not interchangeable conclusions. |
| Memory-related evidence | Confirm that a data source actually records memory permissions before making a claim about memory protection. |
| Benign activity | Review approved diagnostic software and normal application behavior before tuning an alert. |
| Evidence gap | Record absent telemetry or unresolved details as unverified instead of guessing. |

**What I learned:** Static analysis and historical logs answer different questions. I used Ghidra and Splunk to distinguish file capabilities from recorded library loads and avoid assuming that a single imported function explained the activity. Correlate multiple sources and document confidence, false positives and limitations. This is a study reference, not a validated production rule or a reproduction of the training scenario.

**References:** [Microsoft Sysmon event descriptions](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) · [MITRE ATT&CK Process Injection](https://attack.mitre.org/techniques/T1055/) · [Ghidra](https://ghidra-sre.org/).


### 16. Credential access investigation – Evaluate the evidence

**What is LSASS?** A Windows process that helps manage sign-ins and authentication.

**Example:** Like a building's security desk, it helps verify who is allowed to enter. An unexpected program interacting with it deserves investigation.

**What is credential dumping?** An attempt to obtain sensitive authentication information from a system.

**Example:** An analyst sees a program accessing a sensitive service and checks related historical records for additional evidence of unauthorized access.

#### Step 1 – Review recorded process access

In an authorized Splunk environment, select the investigation time range and the approved Windows event index. Replace the example index with the appropriate one.

```spl
index=windows (EventCode=10 OR EventID=10)
| table _time host SourceImage TargetImage CallTrace
```
**Overview:** Displays recorded interactions between programs and available call traces.

#### Step 2 – Correlate supporting evidence

| Evidence | Defensive interpretation |
|---|---|
| Process creation | Establish what program started, when and on which computer. |
| Process access | Review unexpected interactions with sensitive processes. |
| File creation | Identify related artifacts when captured by the available logging configuration. |
| Endpoint alerts | Check whether the security product reported a detection or blocking action. |

#### Step 3 – Document the outcome

Classify the evidence as confirmed suspicious activity, confirmed benign activity, or inconclusive. Process access alone does not establish theft. A file's presence does not demonstrate that usable credentials were recovered. Handle potential sensitive artifacts under the organization's evidence-handling policy; do not extract or disclose their contents.

**What I learned:** Correlate process-access events and other recorded evidence before reporting the outcome of a suspected credential access incident.

### 17. Privilege and COM registration investigation – Compare against a trusted baseline

**What is privilege escalation?** Obtaining a higher level of access than an account or program normally has.

**Example:** A regular employee unexpectedly gains administrator-level permissions. An analyst checks whether the change was authorized.

**What is COM?** Component Object Model, a Windows technology that lets software use shared components.

**Example:** Multiple applications can use the same Windows component instead of building that capability separately.

**What is a CLSID?** A Class Identifier is a unique label Windows uses to identify a registered COM component.

**Example:** Like a catalog number, it helps Windows locate the intended component even when several components have similar names.

**What is COM hijacking?** Unauthorized modification of a component registration intended to cause software to use an unexpected component.

**Example:** A security analyst finds that an approved registration differs from the organization's trusted configuration and investigates the discrepancy.

#### Step 1 – Review historical records

```spl
index=windows (EventCode=13 OR EventID=13)
| table _time host Image TargetObject Details
```
**Overview:** Displays the program associated with recorded registry value changes and the new value, when available.

#### Step 2 – Validate identity and authorization

- Compare recorded registrations with a trusted configuration, approved changes and software inventory.
- Compare historical image loads, file fingerprints and process relationships.
- Check timestamps and process GUIDs rather than relying on a filename or process ID alone.
- Record whether the change was authorized, unexpected, or unresolved.

**What I learned:** Windows' legitimate shared components and administrative mechanisms can appear in suspicious investigations. The name of a legitimate component alone does not establish malicious activity.

### 18. Advanced Windows telemetry – Understand call stacks and process identity

**What is a system call (syscall)?** A request from a program to the operating system for a protected service, such as managing memory or accessing a file.

**Example:** A document editor asks Windows to open a saved document. Windows handles the underlying request.

**What are direct and indirect system calls?** Terms describing different paths that a program may use to request operating-system services. Understanding system-call concepts helps defenders recognize potential telemetry gaps.

**What is a call stack?** A record of the sequence of function calls active at a particular point in time.

**Example:** A receipt system records that a purchase went through the checkout, payment and receipt-printing components. The analyst uses that record to understand which components were involved.

**What is ETW-TI?** Windows Event Tracing for Windows Threat Intelligence, a security-oriented telemetry source available in some authorized collection environments.

**Example:** An investigator compares a recorded process-related observation with Sysmon's process creation and image-load records.

#### Step 1 – Confirm available telemetry

```spl
index=windows
| stats count by sourcetype
```
**Overview:** Summarizes available log types for the selected period.

#### Step 2 – Review the original records

| Field or concept | What to review |
|---|---|
| Event time | Compare timestamps using the same time zone. |
| Process ID (PID) | A temporary number assigned to a running program; Windows can reuse it. |
| Process GUID | A process-specific identifier in Sysmon records, useful for correlation. |
| Process creation time | Helps distinguish separate instances that used the same PID. |
| Caller and target | Distinguish the program associated with an action from the program affected by it. |
| Call stack / call trace | Review recorded function or module names if available; names and offsets are observations, not proof of an attack. |
| File fingerprint | Compare matching hashes when available to distinguish different files with the same name. |

#### Step 3 – Verify findings and limitations

Compare the appropriate records on the same host and time period. Check the raw event and confirm which fields actually exist. An unfamiliar function, incomplete call stack or memory event is not sufficient by itself to establish the cause or success of suspicious activity.

**What I learned:** Combine Sysmon and available ETW-TI telemetry to investigate historical activity. Use process identity and timing to avoid conclusions based on reused process IDs. Document visibility gaps; no source alone guarantees coverage.

### 19. Ghidra – Important key terms

**Objective:** Understand the terminology used when reviewing a program without executing a suspicious sample.

#### Project and file information

![Ghidra import results summary field labels; sample-specific values withheld](screenshots/memory-investigation/05_ghidra_import_fields.png)

**Screenshot:** Ghidra's Import Results Summary displays useful categories for documenting file metadata; original file-specific values withheld.

| Key term | What is it? | Example |
|---|---|---|
| Ghidra | A tool that helps analysts examine compiled software. | Inspect a calculator to understand what it contains without opening the calculator. |
| Reverse engineering | Studying a finished program to understand its design and behavior. | Examining the parts of a clock to understand how it keeps time. |
| Static analysis | Examining a file without running it. | Reading a recipe without preparing the meal. |
| Dynamic analysis | Observing an authorized program while it runs in a controlled environment. | Watching a known-good calculator display the result of an addition. |
| Project | A workspace containing imported files and analysis notes. | A case folder holding the files, observations and bookmarks for one investigation. |
| Binary / executable | A file containing instructions in a computer-readable form. | A compiled calculator application. |
| DLL (Dynamic-Link Library) | A file that contains reusable code or resources used by programs. | Several applications use a shared printing component. |
| PE (Portable Executable) | A common Windows file format for executables and DLLs. | An EXE or DLL organized in a format Windows understands. |
| Architecture | The type of processor instructions a program is designed to use. | A 64-bit Windows program compared with a 32-bit program. |
| Section | A region of a binary containing a particular type of information. | Separate areas for instructions, read-only text and other data. |
| File hash | A calculated fingerprint of a file's contents. | Compare two documents' fingerprints to determine whether their contents match. A match does not prove the file is safe. |
| Digital signature | Information that can help verify a file's signer and integrity. | Checking the publisher of a signed installer; a valid signature is not a guarantee of harmless behavior. |

#### Ghidra interface and analysis views

| Key term | What is it? | Example |
|---|---|---|
| CodeBrowser | Ghidra's main interface for inspecting program information. | A single workspace with the program listing, symbols and readable analysis views. |
| Auto Analyze | Ghidra's automated attempt to recognize code, data and useful relationships. | A tool sorts and labels parts of a document; the analyst verifies the labels. |
| Symbol Tree | An organized view of named program items. | A table of contents listing functions, imports and exports. |
| Program Tree | A view of how the program's sections or groups are organized. | Chapters that organize a large manual. |
| Listing | An address-by-address view of instructions and data. | A numbered list of the individual steps a program contains. |
| Disassembler | Converts computer-readable instructions into assembly language. | Translating numerical machine instructions into readable instruction names. |
| Assembly | A low-level language representing processor instructions. | An instruction to add two numbers or move a value. |
| Decompiler | Produces a higher-level approximation of the compiled logic. | Reconstructing a readable version of a simple calculator's addition steps. |
| Pseudocode | A readable approximation of the program logic, not necessarily its original source code. | A simplified outline showing how a total is calculated. |
| Defined Strings | A view of recognized text stored in the program. | Finding an ordinary error message such as "File not found." |
| Function Graph / Control flow | A visual map of possible routes through a function. | A flowchart showing what happens after a yes-or-no decision. |
| Bookmark / Comment | An analyst's marker or note about an observation. | Marking a relevant error message so it can be reviewed later. |

#### Functions, symbols and evidence

| Key term | What is it? | Example |
|---|---|---|
| Function | A reusable group of instructions that performs a task. | A calculator function that adds two numbers. |
| Symbol / label | A name associated with a location or item in the program. | A label named `calculate_total` for a calculation. |
| Entry point | The starting location selected when a program or component is initialized. | The opening step in a set of instructions. |
| Import | A reference to a function or resource supplied by another component. | An application references a shared Windows printing function. |
| Export | A function or item a module makes available to other components. | A reusable library offers an addition function to its users. |
| External function | A function defined in another module or library. | A text editor requests a standard Windows service. |
| `FUN_...` | A name automatically assigned by Ghidra when the original function name is unavailable. | Like labeling an unidentified part "Item 12" until its purpose is understood. |
| Cross-reference (XREF) | A reference that links a program location to another location or item. | A reference in a manual pointing to a related chapter. |
| String | Stored text, such as a message or label. | A program contains the words "Save As." That does not prove the message was displayed. |
| Variable | A named or inferred storage location for information used by a program. | A calculator stores the current total. |
| Parameter / argument | Information passed to a function so it can perform a task. | Two numbers sent to an addition function. |
| Return value | Information a function provides after performing its task. | The sum returned by an addition function. |
| Data type | The kind of information a value represents. | A whole number compared with a text label. |
| Address | A location in a program's memory view. | A numbered location in a large storage cabinet. |
| Offset | The distance from a specified starting location. | Shelf 5, position 3, measured from the beginning of the shelf. |
| Register | A small, fast storage location inside the processor. | A temporary notepad for a value the processor is working on. |
| Stack | Temporary storage used during program execution, including information associated with function calls. | A stack of work orders, with the current job on top. |
| Call stack | A record of active function calls at a particular moment. | A list showing checkout called payment, which called receipt printing. |
| Debugger | A tool for observing a running program in a controlled environment. | Watching a known-good practice application calculate a total. |
| Breakpoint | A selected point where a debugger pauses an authorized test program. | Pausing a practice calculator before it displays a result. |

**Evidence check:** Ghidra's generated labels, decompiled logic, imported names, strings and addresses describe static observations and inferred possibilities. Static observations do not prove function execution. Use separate historical records and validated evidence to support incident conclusions.


#### Windows API functions – First-time reverse engineering reference

**What is a Windows API function?** A named service a program can request from Windows to perform everyday tasks, such as opening a document, displaying a message or checking a setting.

**Example:** A restaurant menu lists available meals. In Ghidra, an imported API name identifies an available software capability. A menu entry does not prove a customer ordered a meal, just as an import does not prove execution.

##### File and folder activity

| Windows API function | What is it? | Everyday example |
|---|---|---|
| `CreateFileW` | Opens or creates a file or another supported resource. | A text editor opens an existing document or creates a new document. |
| `ReadFile` | Reads information from an open file or supported device. | A text editor reads a document for display. |
| `WriteFile` | Sends information to a file or supported device. | A user saves changes to a document. |
| `GetFileAttributesW` | Checks basic file or folder properties. | A file manager checks whether an item is marked read-only. |
| `DeleteFileW` | Requests removal of a file. | An approved application removes an obsolete temporary file. |

**What to look for:** Review available file names and compare the program's expected purpose with recorded file activity. File access is common in legitimate software.

##### Program and process activity

| Windows API function | What is it? | Everyday example |
|---|---|---|
| `CreateProcessW` | Starts another program. | A document manager opens an approved PDF reader. |
| `GetCurrentProcessId` | Retrieves the running program's own process identification number. | A diagnostic application records its own PID for troubleshooting. |
| `GetExitCodeProcess` | Checks the status or completion result of a process. | A software installer checks whether an approved helper application finished successfully. |
| `ExitProcess` | Ends the calling program. | A calculator closes after a user selects Exit. |

**What to look for:** Compare the program's expected launch behavior with historical process creation records, parent-child relationships and software inventory. An import does not establish which program started.

For more terminology related to recorded cross-process interactions, refer to the [Windows API names reference in Section 15](#windows-api-names--static-analysis-reference).

##### Windows registry activity

| Windows API function | What is it? | Everyday example |
|---|---|---|
| `RegOpenKeyExW` | Opens a requested section of the Windows settings database (registry). | An application opens its stored preferences. |
| `RegQueryValueExW` | Reads information from a registry setting. | A desktop application checks a saved display preference. |
| `RegSetValueExW` | Creates or updates a registry value. | An approved application saves a new display preference. |
| `RegCloseKey` | Closes access to an opened registry key. | An application finishes checking its preferences. |

**What to look for:** Compare recorded settings activity against approved software behavior and known-good configuration. A read request does not establish a modification, and a modification does not automatically establish malicious intent.

##### Network activity

| Windows API function | What is it? | Everyday example |
|---|---|---|
| `WinHttpSendRequest` | Sends a web request. | An approved weather application requests the latest forecast. |
| `WinHttpReadData` | Reads information received through a web request. | A weather application receives forecast information for display. |

**What to look for:** Compare available network connection records and expected application behavior. A network-related import does not identify a confirmed destination, transmitted content or successful communication.

##### Memory and everyday program behavior

| Windows API function | What is it? | Everyday example |
|---|---|---|
| `HeapAlloc` | Reserves working memory from a program's heap (a pool of temporary storage). | A photo viewer reserves space to hold an image. |
| `HeapFree` | Releases previously reserved heap memory. | A photo viewer releases storage after closing an image. |
| `MessageBoxW` | Displays a message or question to the user. | An application displays a confirmation prompt. |
| `GetLastError` | Retrieves the calling thread's most recently recorded error code when relevant. | An application checks why an attempted file operation failed. |

**What to look for:** Distinguish ordinary program activity, error handling and memory management from suspicious observations. Routine function names alone do not confirm unwanted behavior.

##### Common Windows libraries in Ghidra

| Library | Plain-language purpose |
|---|---|
| `kernel32.dll` | Core Windows services, including files, processes and memory management. |
| `advapi32.dll` | Additional Windows services, including registry operations. |
| `winhttp.dll` | Web communication services for applications. |
| `user32.dll` | Windows user-interface services, including messages and windows. |

**Name reminder:** Windows function names ending in `W` commonly use Unicode text. Names ending in `A` commonly use Windows code-page text. A suffix describes how text is represented, not an indication of malicious behavior. Library names can vary because Windows may forward functions between components.

##### Beginner analyst checklist

1. **Verify file identity:** Record the file type, fingerprint and approved source before static inspection.
2. **Review the Symbol Tree:** Use the Imports view to identify recognizable Windows function names and the Functions view to distinguish named program functions from generated labels.
3. **Organize observations:** Group imported functions by broad purpose, such as files, processes, registry, network, memory or user interface.
4. **Check the context:** Compare the function's documented purpose with the expected software behavior. Use Ghidra's general file information, readable strings and available code views as supporting observations.
5. **Correlate evidence:** Review existing authorized endpoint and network records. Check applicable log coverage, process identity and timing.
6. **Record the conclusion:** Document the observed import, possible capability, supporting records and confidence. Mark unsupported conclusions as inconclusive.

**Example investigation note:** Ghidra lists `CreateFileW` and `ReadFile` for an authorized document viewer. The imports suggest file interaction. Historical file activity from the same program instance provides separate evidence about actual behavior.

**Important:** Imported Windows APIs are common in legitimate applications and suspicious files. Function names are investigation clues, not attack signatures, execution evidence or instructions to recreate a technique. Do not execute an untrusted sample during static analysis.

**Official references:** [Microsoft file management functions](https://learn.microsoft.com/en-us/windows/desktop/FileIO/file-management-functions) · [Process and thread functions](https://learn.microsoft.com/en-us/windows/win32/ProcThread/process-and-thread-functions) · [Registry functions](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-functions) · [WinHTTP functions](https://learn.microsoft.com/en-us/windows/win32/winhttp/winhttp-functions) · [Heap functions](https://learn.microsoft.com/en-us/windows/win32/Memory/heap-functions) · [MessageBoxW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-messageboxw) · [GetLastError](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-getlasterror).

### 20. Alert fine-tuning – From initial alert to continuous review

**What is fine-tuning?** Improving an existing security alert so that it produces useful, actionable information without overwhelming analysts with unnecessary notifications or losing important events.

**Example:** A monitoring system sends six notifications about the same unexpected service stop. The SOC groups related notifications into one case while preserving every original record and keeping unrelated incidents visible.

The following is a fictional, defensive training example. It uses a sample index and illustrative counts, not production measurements or course data.

#### Step 1 – Define the detection objective

Identify unexpected service stops that require SOC review. Document the alert owner, data source, expected coverage and the response procedure. Do not change the detection's underlying criteria merely to reduce alert volume.

#### Step 2 – Establish the baseline

Review seven days of historical alerts in the fictional training index. In this example, the original detector already produced the alert records.

```spl
index=training_alerts alert_name="Unexpected service stop"
| table _time host service incident_id severity
```
**Overview:** Displays each alert notification and the affected service. An individual event might be a repeat notification for an existing case.

#### Step 3 – Investigate the noise

Compare notifications with their original event records and case history. In the illustrative dataset, 120 notifications refer to 20 separate incidents. Verify that `incident_id` is an authoritative correlation identifier assigned by the monitoring or case management system, not an arbitrary value originating from an untrusted source. Review missing identifiers individually.

#### Step 4 – Refine presentation without removing detection coverage

Test a case summary that groups notifications about the same confirmed incident, preserving the underlying alerts. The example assumes verified, populated grouping fields; separately retain and review records with missing fields.

```spl
index=training_alerts alert_name="Unexpected service stop"
| stats count as notifications min(_time) as first_seen max(_time) as last_seen values(severity) as severities by host service incident_id
| convert ctime(first_seen) ctime(last_seen)
```
**Overview:** Groups repeated notifications into a reviewable case summary, showing counts, times and severity. Original records remain available. Use this summary as a case view, not as a substitute for the original detector.

#### Step 5 – Validate before release

| Test | Expected result |
|---|---|
| Multiple notifications for one confirmed incident | One case summary plus the original notifications. |
| Two separate incidents involving the same service | Two separate cases. |
| Missing or unverified grouping identifier | Retain original alerts for individual review. |
| New severity information | Preserve and surface it to the analyst. |
| Delayed or missing telemetry | Detect the collection gap and keep the original alert workflow available. |

Compare the old and proposed outputs side by side using approved historical and synthetic evidence. Do not deploy if a known incident disappears.

#### Step 6 – Measure the improvement

| Metric | Before | After (illustrative) |
|---|---:|---:|
| Analyst review items | 120 notifications | 20 case summaries |
| Distinct documented incidents represented | 20 | 20 |
| Original alert records retained | 120 | 120 |
| Reduction in duplicate review workload | Baseline | 83.3% |

**Overview:** The example reduces review items by 100, or approximately 83.3%, while preserving all original alert records and all 20 known incidents. This is a duplicate-work reduction, not an 83.3% reduction in false positives or proof that every real incident would be detected.

#### Step 7 – Review, approve and deploy

Save the previous version, record the proposed change and have the detection owner or a second analyst review coverage. Test the summary in parallel before switching the analyst view. Establish a rollback plan and confirm the original detection continues to run.

#### Step 8 – Monitor and repeat

Review alert volume, missed incidents, confirmed true positives, false positives, telemetry coverage and analyst feedback. Re-evaluate after software or environmental changes. Revert the change if evidence of lost visibility appears.

<details>
<summary><strong>Alert review model – expand checklist</strong></summary>

| Review item | Decision / evidence to record |
|---|---|
| Detection purpose | What behavior or condition is the alert intended to identify? |
| Data quality | Are required records and fields available? |
| Disposition | True positive (confirmed relevant activity), false positive (alert condition incorrectly identifies the intended behavior), benign true positive (correct observation of authorized activity), or inconclusive. |
| Proposed change | What changes, and why? |
| Coverage | Do distinct incidents and high-priority notifications remain visible? |
| Test results | What historical and synthetic cases were checked? |
| Approval | Who reviewed and approved the change? |
| Rollback | How can the previous version be restored? |
| Follow-up | When will alert quality and coverage be reviewed again? |

</details>

**What I learned:** Fine-tuning should improve alert quality and analyst efficiency while protecting detection coverage, preserving evidence and tracking measurable outcomes.

## Module completion and accomplishments

**HTB Academy:** Introduction to Detection Engineering  
**Completion:** 29 of 29 sections completed on December 28, 2026 (HST).  
**Learning milestone:** +200 cubes awarded for module completion, as shown by the Academy completion notification.

- Applied the Summiting the Pyramid framework and MITRE ATT&CK, CAR, D3FEND and Navigator to organize defensive research.
- Practiced Windows telemetry analysis with Splunk, Sysmon, ETW-TI and other available logs.
- Reviewed static file information, imports, functions, strings and evidence identity with Ghidra and related tools.
- Investigated recorded suspicious program relationships, DLL loads, registry changes, memory-related activity, credential access indicators and call stacks.
- Practiced correlating process IDs, process GUIDs, file fingerprints and timestamps; resolved misleading results caused by PID reuse and incomplete telemetry.
- Documented investigation workflows, troubleshooting, evidence limitations and reusable defensive lessons.

The accomplishments reflect authorized training and historical evidence analysis, not a production incident or a proven production detection.

## Why it matters

| Skill | Why it matters to a SOC |
|---|---|
| Behavioral detection | Helps identify suspicious activity even when individual filenames or indicators change. |
| Telemetry validation | Prevents missing records or incomplete collection from being mistaken for evidence that nothing happened. |
| Static and recorded evidence correlation | Improves confidence in findings and prevents a possible capability from being reported as a confirmed action. |
| Process identity and timeline analysis | Helps avoid associating events with the wrong program or reused PID. |
| Alert fine-tuning | Reduces duplicate analyst effort while maintaining visibility of important events. |
| Evidence-based reporting | Produces defensible findings, clearer handoffs and better prioritization for incident response. |

**Overall takeaway:** Detection engineering is an ongoing cycle: research, identify reliable evidence, design a detection, validate it, review the outcome and improve it without sacrificing coverage.

## Module review

<details>
<summary><strong>HTB Academy course review (5/5 draft)</strong></summary>

Excellent hands-on module covering detection engineering, Splunk, Windows telemetry, MITRE ATT&CK and Ghidra. It strengthened my ability to correlate evidence and refine alerts. More examples of alert tuning would make it even better.

</details>


## Summary of Findings

- Use the ATT&CK knowledge base to organize behaviors, the Cyber Analytics Repository to find detection examples, the D3FEND framework to research defenses, and Navigator to compare priorities.
- Establish telemetry coverage before interpreting a search result.
- Test detection logic with known benign activity and document what the evidence actually supports.
- Preserve privacy and distinguish intelligence, hypotheses, and verified observations.
- Compare static file information with recorded or live runtime evidence; troubleshoot debugger dependencies before relying on a capture.
- Classify host and network observables using Summiting the Pyramid, link observables to reliable telemetry and document evidence limitations.
- Investigate PUA alerts using recorded process, network and file evidence; compare static imports with observed activity.
- Review library-load and registry-change records in chronological order and verify baseline configurations without modification.
- Identify files, review process relationships and compare static memory observations with recorded evidence.
- Distinguish DLL imports, exports and generated function labels from observed library-loading and thread-related telemetry; avoid claiming an unverified behavior.

- Evaluate credential-access findings with supporting evidence; distinguish suspicious behavior from confirmed outcomes.
- Use trusted baselines, process creation times and available call traces to correlate historical activity.
- Fine-tune alerts through measured, reversible changes, independent review and coverage validation.

## Troubleshooting

[Open the troubleshooting guide](../../troubleshooting/detection-engineering/detection-engineering-cheat-sheet/README.md) for all command, telemetry, debugger, scoring, static analysis, memory-evidence and DLL-investigation fixes.

## Supporting material

- [Ghidra debugger setup and troubleshooting](../../troubleshooting/detection-engineering/detection-engineering-cheat-sheet/debugger-setup.md).
- [Threat hunt comparison guide](../../threat-hunt/proactive-threat-hunt-correlation/guides/manual-correlation.md).

### Screenshot evidence and publication scope

[View 16 publication-safe screenshots](screenshots/) covering a harmless test-process launch, Ghidra setup, Python installer verification, debugger troubleshooting, investigation folder setup, general imported-function views, file format identification and fingerprint generation. Only generic tool interfaces and workflows appear in the additional screenshots; sample identifiers, paths, hashes, assessment-specific results and private lab information are withheld. Original screenshots remain private. The public images document tool usage, not a walkthrough of the paid module.

## References

- [Hack The Box Academy – Introduction to Detection Engineering](https://academy.hackthebox.com/course/preview/introduction-to-detection-engineering) — learning context.
- [Hack The Box publication guidelines](https://help.hackthebox.com/en/articles/5188925-streaming-writeups-walkthrough-guidelines).
- [MITRE ATT&CK](https://attack.mitre.org/) · [MITRE Cyber Analytics Repository](https://car.mitre.org/) · [MITRE D3FEND](https://d3fend.mitre.org/) · [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
- [Microsoft Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent) · [Sysmon event descriptions](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).
- [Ghidra Debugger](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/A1-GettingStarted.html) · [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) · [Python 3.12.10](https://www.python.org/downloads/release/python-31210/).
- [Frida JavaScript application programming interface](https://frida.re/docs/javascript-api/) · [FreeRDP on Kali](https://www.kali.org/tools/freerdp3/).

[Detection Engineering index](../README.md) · [Repository home](../../README.md)
