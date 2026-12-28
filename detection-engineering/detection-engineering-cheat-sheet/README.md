# Detection Engineering Cheat Sheet | Defensive Research & Windows Telemetry

**Author:** James Banday  
**Date:** December 27, 2026 (Hawaii Standard Time)  
**Status:** Study reference in progress  

A beginner-friendly reference for researching attacker behavior, comparing detection coverage, examining Windows activity and preparing a debugger for authorized analysis. These are original, reusable defensive exercises based on public documentation. Use only your own or authorized laboratory systems.

> Learning context: Hack The Box Academy's Introduction to Detection Engineering. This is not a course solution or walkthrough. It does not contain assessment questions, flags, lab credentials, proprietary course material or lab-specific answers.

## Overview

### What is detection engineering?

Creating and validating ways to identify suspicious activity. For example, an analyst can monitor unusual processes rather than relying only on a known malicious file name.

### What is Summiting the Pyramid?

**Summiting the Pyramid** is a framework from the MITRE Center for Threat-Informed Defense that helps security teams build and evaluate reliable detections. It builds on the Pyramid of Pain by considering both what defenders notice and the quality of the evidence available to them.

![Summiting the Pyramid: how security clues relate to behaviors, tools and short-lived details, and five levels of detection strength](diagrams/summiting-the-pyramid-large-text.svg)

**How to read the diagram:** Start on the left with the clues defenders can notice. The middle groups those clues into three types: behaviors, tools, and short-lived details. The right shows how dependable a detection can be, from temporary clues (level 1) to the essential behavior of a technique (level 5).

**Example:** Instead of alerting only when one known suspicious file is found, a security team looks for a recurring suspicious activity pattern, uses trustworthy records to verify it, and tests whether the alert works consistently. This makes detection more useful even when individual clues change.

**Key takeaway:** Collect reliable evidence, design alerts around meaningful behavior, and regularly test and improve them.

**Source:** [MITRE CTID — Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/).

### What I learned

| Concept | Plain-language meaning |
|---|---|
| Summiting the Pyramid | Build stronger detections using meaningful behaviors, reliable evidence, and ongoing validation. |
| [MITRE ATT&CK](https://capec.mitre.org/about/attack_comparison.html) | Adversarial Tactics, Techniques, and Common Knowledge. A common vocabulary for attacker goals (tactics), methods (techniques) and individual implementations (procedures). |
| [MITRE Cyber Analytics Repository (CAR)](https://car.mitre.org/) | Example detection analytics and their required evidence sources. |
| [MITRE D3FEND](https://d3fend.mitre.org/faq/) | Detection, Denial, and Disruption Framework Empowering Network Defense. Documents defensive methods and the system artifacts they examine. |
| ATT&CK Navigator | Color-coded visual comparison of techniques across hunts. |
| Windows telemetry | Records and observations that describe activity on a computer. |
| Windows application programming interface and Frida | Windows functions and a tool for observing their arguments in an authorized test process. |
| Static and dynamic analysis | Inspect what a program may do, then verify what was observed during execution. |
| Debugger troubleshooting | Resolve interpreter and library compatibility issues before collecting runtime evidence. |
| Host and network detection scoring | Classify observable behaviors and the telemetry that records them. |
| PUA investigation | Review recorded process, network and file activity and compare it with static file information. |
| Suspicious DLL and registry activity | Compare library-load and registry records with a known-good configuration. |

**Analysis objective:** Select a technique, choose suitable telemetry, examine the recorded activity, validate a harmless control and document evidence gaps.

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
| Frida | Shows what functions a running program calls and the information it passes to them. |
| Microsoft Sysmon (System Monitor) | Records selected program, network and file activity for security investigations when configured. |
| Splunk Enterprise | Searches and organizes collected security records. |
| Zeek | Records network protocol and connection metadata for investigation. |
| Microsoft Process Monitor | Records live program, file, and registry activity. |
| Ghidra | Examines executable files and, with a configured debugger, observes running programs. |
| Windows debugger engine (WinDbg / DbgEng) | Connects Ghidra to Windows processes for runtime observation. |

## 1. Kali Linux – Command essentials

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

## 2. MITRE ATT&CK – Research attacker behavior

Run these commands with the Python environment activated. They retrieve public ATT&CK data; no target system is required.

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

**What I learned:** Structured Threat Information Expression (STIX) is a threat intelligence format. [Trusted Automated Exchange of Intelligence Information (TAXII)](https://wiki.oasis-open.org/cti/) is a way to exchange it. ATT&CK data changes over time. Record the version and distinguish public reporting from local evidence.

[ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/) · [ATT&CK Python Client](https://attackcti.com/playground/2-Collect_Matrix_Specific_Functions.html)

## 3. MITRE Cyber Analytics Repository – Find detection ideas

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

**What I learned:** First identify the behavior, then the necessary logs, and then the detection logic. Confirm the log source exists before running an analytic. A rule match requires investigation, not an immediate incident declaration.

[Public Cyber Analytics Repository](https://github.com/mitre-attack/car)

## 4. MITRE D3FEND – Research defensive methods

**What is MITRE D3FEND?** A knowledge graph that connects security countermeasures with the behaviors and artifacts they address.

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

**What I learned:** The ATT&CK knowledge base describes attacker methods; the Cyber Analytics Repository suggests analytics; the D3FEND framework helps identify defensive approaches. The interface response structure and mappings can change. Empty output does not mean that a defensive method is unavailable.

[D3FEND application programming interface documentation](https://next.d3fend.mitre.org/api-docs/)

## 5. ATT&CK Navigator – Compare documented threat hunts

```bash
xdg-open https://mitre-attack.github.io/attack-navigator/
```
**Overview:** Opens the interactive matrix in your browser.

1. Create an Enterprise layer for each investigation.
2. Select only the techniques supported or considered in the hunt.
3. Assign the same score per mapped technique, such as 10.
4. Under **Create Layer from Other Layers**, combine the scores.

### Combine layer scores

```text
a+b
```
**Overview:** Adds the technique scores from two existing layers. Use the actual yellow layer variables shown in Navigator.

**What I learned:** A high score means the technique was mapped in more hunts, not that it was confirmed malicious. Use the full context and evidence before prioritizing detections.

[My 10-hunt correlation, ready-made JavaScript Object Notation (JSON) layers and manual guide](../../threat-hunt/proactive-threat-hunt-correlation/README.md)

### Capture a training screenshot in Kali (Xfce)

```bash
xfce4-screenshooter -f -d 10 -s ~/navigator_example.png
```
**Overview:** Takes a full-screen screenshot after ten seconds.

```bash
xdg-open ~/navigator_example.png
```
**Overview:** Opens the saved screenshot. Check it for sensitive information before sharing.

## 6. Windows – Understand telemetry and check visibility

Use an authorized Windows virtual machine for these read-only checks.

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

### Research operating-system definitions from Kali

```bash
curl -fsSL 'https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/include/asm/msr-index.h' | grep -w MSR_EFER
```
**Overview:** Reads a published example of a processor register definition, without reading or modifying the running central processing unit.

```bash
curl -fsSL 'https://learn.microsoft.com/en-us/windows/win32/fwp/' | grep -i 'filtering' | sed 's/<[^>]*>//g'
```
**Overview:** Searches public Windows network-filtering documentation for a keyword.

### Connect to your authorized Windows virtual machine

Run from Kali:

```bash
xfreerdp3 /v:LAB_WINDOWS_IP /u:LAB_USER /dynamic-resolution
```
**Overview:** Opens a Remote Desktop Protocol connection. Replace the placeholders with the authorized virtual machine’s Internet Protocol address and username. Enter the password when prompted.

### Read Windows logs (PowerShell)

#### Check event log availability

```powershell
Get-WinEvent -ListLog '*Sysmon*' | Select-Object LogName, RecordCount
```
**Overview:** Checks whether a Sysmon event channel is present and has records.

```powershell
Get-WinEvent -ListLog 'Security','Microsoft-Windows-Sysmon/Operational' |
    Select-Object LogName, IsEnabled, RecordCount, LogMode, MaximumSizeInBytes
```
**Overview:** Checks if each log is enabled, its record count, retention mode and maximum size. Missing or inaccessible channels may report an error.

#### Review Windows event logs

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

### Inspect Windows defensive components

#### Check a PowerShell file path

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

#### Check library function names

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

**What I learned:** Logs, providers and installed components describe different types of visibility. Check the time range, permissions and collection configuration before judging an empty result.

[Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Windows process auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation) · [Antimalware Scan Interface documentation](https://learn.microsoft.com/en-us/windows/win32/amsi/antimalware-scan-interface-portal) · [Filter Manager](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/filter-manager-concepts) · [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/)

## 7. Anaconda Prompt – Prepare Python and Frida

**What is Anaconda?** A Python distribution that includes Conda, a tool for managing software packages and separate workspaces. Anaconda Prompt is a Windows command-line window configured to use Conda.

**Example:** Keep Frida and its Python requirements in a separate workspace so they do not interfere with other projects.

### Check the existing environment

On Windows, open **Start → Anaconda Prompt**. A prompt beginning with `(base)` means the default Conda environment is active. Run these commands separately:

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

### Optional – Set up a separate practice environment

Only install software in your own or approved lab virtual machine. Run these commands in order if a new environment is needed:

| Command | Overview |
|---|---|
| `conda create -n detection-lab python=3.11 pip` | Creates a workspace with Python and pip. Confirm the package plan when prompted. |
| `conda activate detection-lab` | Activates the new workspace. |
| `python -m pip install frida-tools` | Installs Frida's command-line tools into the active workspace. |
| `frida --version` | Verifies that Frida is available. |
| `conda deactivate` | Leaves the environment after you finish using Frida. |

**What I learned:** Use Anaconda Prompt to manage Python tools, PowerShell for PowerShell commands, and a separate Command Prompt window to generate harmless test activity. Keep the environment active while running Frida.

[Conda getting started](https://docs.conda.io/projects/conda/en/stable/user-guide/getting-started.html) · [Frida installation](https://frida.re/docs/installation/)

## 8. Frida – Observe benign application activity

**What is Frida?** A dynamic instrumentation toolkit that can observe function calls in a running process. This independent practice uses only your own disposable Command Prompt window and a harmless text file. Do not instrument security software, third-party processes or sensitive sessions.

### Step 1 – Start your test process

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

### Step 2 – Prepare a telemetry script

In PowerShell:

```powershell
notepad "$env:USERPROFILE\telemetry-demo.js"
```
**Overview:** Opens the JavaScript file for editing.

Paste and save the code below, or download the [ready-to-use demo script](scripts/telemetry-demo.js):

```javascript
// Monitor harmless process and file requests without changing them.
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

### Step 3 – Attach to the test process

Open an Anaconda Prompt or Command Prompt with Frida installed:

```cmd
frida --version
```
**Overview:** Displays the installed Frida version.

```cmd
frida -p PID -l "%USERPROFILE%\telemetry-demo.js"
```
**Overview:** Attaches Frida to the process identifier from Step 1 and loads the monitoring script. Replace `PID` with your own test process identifier.

### Step 4 – Generate harmless telemetry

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

**What I learned:** Process creation and file activity use different function inputs. A recorded request describes requested activity, not necessarily a successful operation. Corroborate with Sysmon or Windows event logs if they are enabled.

[Frida JavaScript application programming interface](https://frida.re/docs/javascript-api/) · [Windows process creation application programming interface](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) · [Windows file application programming interface](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)

## 9. Static and dynamic analysis – Verify observed behavior

**What is static analysis?** Examining a file without opening or running the program.

**Example:** An analyst checks a file's fingerprint (hash) and readable text to learn what it may contain. This does not prove what it does when run.

**What is dynamic analysis?** Observing what a program actually does when it runs in an authorized, isolated practice environment, or reviewing its recorded activity.

**Example:** An analyst reviews records from a harmless program to see which files it opens and which libraries it loads.

**Practice result:** I compared library-load records in Splunk and Sysmon, practiced Process Monitor filtering and restored a working Ghidra debugger session after fixing dependencies.

### Step 1 – Inspect a known benign Windows program

```powershell
Get-Item "$env:SystemRoot\System32\notepad.exe" | Select-Object Name, Length, FullName
```
**Overview:** Checks the file's name, size and location without starting it.

```powershell
Get-FileHash "$env:SystemRoot\System32\notepad.exe" -Algorithm SHA256
```
**Overview:** Calculates the file's 256-bit Secure Hash Algorithm fingerprint for identification.

For static inspection in Ghidra, import a benign program you control into a non-shared project. Review its file header and imported libraries. A listed import does not prove that the library was loaded during a specific execution.

### Step 2 – Review recorded image-load events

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

**Evidence check:** Verify the source computer, time range, process image and loaded library. Process identifiers may be reused; correlate with the process GUID (Globally Unique Identifier) when available. Splunk may contain the same underlying System Monitor record, not independent evidence. No results may indicate a logging or retention gap.

### Step 3 – Observe benign activity with Process Monitor

1. Open [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon).
2. Stop capture with `Ctrl + E` if active; clear the displayed capture with `Ctrl + X` in the disposable practice session.
3. Open filters with `Ctrl + L`. Include the process name of a benign program you control and the **Load Image** operation.
4. Enable process and thread activity, start capture, and open the benign program.
5. Stop capture. Review the library path and operation rather than relying on the file name alone.

**What I learned:** An empty filtered screen does not prove a library was never loaded. A file access event is not the same as a library-load event. A matching Process Monitor load was not established during my earlier filtering exercise; the recorded System Monitor evidence and later debugger observation provided the verification instead.

## 10. Ghidra debugger setup and troubleshooting

[Open the illustrated Ghidra Windows debugger setup guide](debugger-setup.md) for Python version compatibility, offline dependencies, the Windows debugger engine and connection verification.

**What I accomplished:** Resolved an interpreter shortcut, incompatible Python package, missing debugger engine path and missing compatibility dependency. Verified successful package imports and a connected 64-bit Windows debugger session with a loaded-module view.

## 11. Regsvr32 – Classify defensive observables with Summiting the Pyramid

**Objective:** Evaluate the reliability of host and network evidence before designing a detection for [MITRE ATT&CK T1218.010 – Regsvr32](https://attack.mitre.org/techniques/T1218/010/).

**What is Regsvr32?** A legitimate Windows utility used to register or unregister software components. Unexpected use warrants investigation, but the utility's presence alone does not establish malicious activity.

**What is an observable?** A detail recorded by a security sensor, such as a process relationship, a library load, a file fingerprint or a network connection.

### Step 1 – Understand the scoring model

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

### Step 2 – Review host and network telemetry

#### Host-based evidence

| Data source | What to review |
|---|---|
| Windows Security Event ID 4688 or Sysmon Event ID 1 | Process creation, parent process and available command-line information. |
| Sysmon Event ID 7 | Recorded library loads; review path, signature and process context when available. |
| Sysmon Event ID 11 | File creation and target path; obtain an actual file hash from authorized evidence rather than assuming this event contains one. |
| Sysmon Event ID 3 / endpoint network telemetry | The process associated with a network connection, when collection is enabled. |
| AMSI-integrated application telemetry | Available script content and security observations; visibility depends on the application. |

**Example:** A software installer may legitimately register a component. Review its parent process, expected installation activity and supporting records before treating that event as suspicious.

#### Network-based evidence

| Zeek log | What to review |
|---|---|
| `conn.log` | Source and destination addresses, ports, timing and connection metadata. |
| `http.log` | Observed HTTP method, URI, user-agent and other available HTTP metadata. |
| `dns.log` | DNS queries and answers. |
| `files.log` / authorized packet capture | Available file metadata or captured content, subject to configuration and visibility. |

**Example:** A connection to a known suspicious address is useful intelligence, but it is not enough on its own to identify the originating application or confirm an incident.

### Step 3 – Investigate and validate the evidence

**What does this mean?** Gather clues, check whether they agree and decide whether the computer's activity is normal or needs further investigation.

**Helpful distinction:** [Static analysis and dynamic analysis](#9-static-and-dynamic-analysis--verify-observed-behavior) explain the difference between examining a file and observing its behavior.

1. **Check the records:** Make sure you have records for the right computer and time.
2. **Check the program:** Find out what started it and whether that is normal.
3. **Compare the clues:** Match the computer's activity with its network activity at the same time.
4. **Score the clues:** Use the pyramid to describe how dependable each clue is. Write down why.
5. **Record your conclusion:** Normal activity, needs investigation or not enough information.

**Example:** A program starts unexpectedly and a network connection is recorded shortly afterward. Check whether an approved software update was running. If the records explain the activity, it may be normal. If not, investigate further.

**How to read a score:** In `4K`, the **4** explains what kind of clue it is; the **K** tells you where the clue was recorded.

These simplified examples illustrate the score format. The actual score depends on the behavior and the sensor recording it.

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

**Evidence check:** Network records show connections but may not name the program that opened them. Compare them with the computer's records. Some website content may be missing or unreadable. PowerShell's script log only describes PowerShell scripts, not every type of script.

**What I learned:** A higher score means the clue is generally more dependable for detection. It does not mean an incident is confirmed. Check several clues together before deciding. This is a study example, not a tested detection or a confirmed incident.

**References:** [MITRE Summiting the Pyramid scoring levels](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/) · [MITRE Regsvr32 detection strategy](https://attack.mitre.org/detectionstrategies/DET0282/) · [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) · [Zeek log guidance](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html)

## 12. Potentially Unwanted Application (PUA) – Investigate recorded evidence

**Objective:** Use Splunk and Ghidra to examine suspicious software activity without running the sample again.

**What is a PUA?** Software that may not be welcome on a computer because it behaves in undesirable ways, such as displaying unwanted advertisements or installing additional software. A PUA alert is a reason to investigate, not automatically proof of malware.

**What is CreateRemoteThread?** A Windows function that allows one running program to create a thread (a unit of work) inside another running program.

**Example:** An authorized diagnostic tool may need to inspect another program while it is running. A security analyst should investigate unexpected interaction between programs to determine whether it is approved activity. The function's name alone does not prove process injection occurred.

**What is a DLL?** A Dynamic-Link Library is a file containing reusable code that a program can use. For example, multiple Windows applications can use a library to perform common tasks. A newly created DLL is not automatically malicious.

### Step 1 – Set the investigation period

Open Splunk Search & Reporting and select the time range relevant to the alert. Start with authorized Windows logs. The following are reusable defensive search examples, not course-specific queries or answers. Use only indexes you are permitted to access and narrow the time range before searching.

### Step 2 – Review process and network records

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

### Step 3 – Review cross-process activity

```spl
index=* (EventCode=8 OR EventID=8)
| table _time host SourceImage TargetImage
```
**Overview:** Displays recorded remote-thread events and their source and target programs. Compare the results with known administrative and diagnostic activity.

In Ghidra, open a non-shared project using an authorized static-analysis file. Review **Symbol Tree → Imports** to see functions referenced by the file without executing it. An imported function indicates possible capability; the recorded events help determine what activity actually occurred.

**Why it matters:** A Sysmon Event ID 8 record describes remote-thread creation, but does not independently identify the exact API called. Static imports provide additional context, not proof of successful execution.

### Step 4 – Review file activity

```spl
index=* (EventCode=11 OR EventID=11)
| search TargetFilename="*.dll"
| table _time host Image TargetFilename
```
**Overview:** Lists recorded DLL file creation events, including the program associated with the event and the created file path.

**Evidence check:** File creation and library loading are different events. Review Sysmon Event ID 7 for recorded library loads if available. A file written to disk does not establish that its code ran.

### Step 5 – Document the findings

| Evidence | What it tells the analyst |
|---|---|
| Process creation | Which program started and where it was located. |
| Network connection | Which destination was contacted. |
| Remote-thread activity | Which programs were involved in recorded cross-process activity. |
| Static imports | Which Windows functions the file may use. |
| File creation / library load | Which files were created or recorded as loaded. |

**What I learned:** I practiced process and network log analysis in Splunk, reviewed remote-thread records and inspected Windows API imports in Ghidra. Combining the records helps explain suspicious software activity. A detection is not confirmed by an isolated clue; document the evidence, context and limitations. This is an authorized study exercise, not a production incident or independently validated detection rule.

**References:** [Microsoft Defender PUA guidance](https://learn.microsoft.com/en-us/defender-endpoint/detect-block-potentially-unwanted-apps-microsoft-defender-antivirus) · [Windows CreateRemoteThread documentation](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createremotethread) · [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events)

## 13. Suspicious DLL activity – Investigate Windows registry changes

**Objective:** Use recorded library-load and registry events to understand unexpected software activity without running a suspicious file or changing the registry.

**What is the Windows registry?** A database that stores Windows and application settings. For example, it stores information about which program should open a particular type of file.

**What is a file association?** A setting that connects a file type to a program. For example, opening a text file normally starts the user's preferred text editor.

**What is Microsoft Management Console (MMC)?** A Windows tool that provides a common interface for administrative tools such as Event Viewer. An unexpected change to an administrative setting warrants investigation.

### Step 1 – Identify the program that loaded a library

Set the investigation time range in Splunk and use authorized Windows logs.

```spl
index=* (EventCode=7 OR EventID=7)
| table _time host Image ImageLoaded
```
**Overview:** Displays recorded library loads, the computer involved, the program that loaded the library and the library path.

**Example:** If an ordinary program loads an unexpected library, verify the library's location and whether the behavior is normal. A library load by itself does not prove malicious intent.

### Step 2 – Review registry change records

```spl
index=* (EventCode=13 OR EventID=13)
| stats count by Image TargetObject
```
**Overview:** Groups recorded registry value changes by program and registry location. Narrow the time range to the relevant activity if there are too many results.

| Field | Simple explanation |
|---|---|
| `_time` | When the recorded activity occurred. |
| `Image` | The program associated with the event. |
| `TargetObject` | The registry location and value name recorded in the event. |
| `Details` | The newly recorded value data, when available. |

**Evidence check:** Event ID 13 reports a recorded value change, not necessarily its previous value. Compare related events in time order and with an approved baseline. A later change may be a restoration; do not assume it proves successful remediation.

### Step 3 – Verify the original record and known-good configuration

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=13} -MaxEvents 5 | ForEach-Object { $_.ToXml() }
```
**Overview:** Retrieves up to five recent local registry-value events in XML format. This is a read-only way to inspect structured event data instead of relying on a rendered message.

```powershell
cmd /c ftype
```
**Overview:** Lists the current Windows file-type associations without changing them. Compare an authorized known-good configuration with the recorded evidence, not with a guessed value.

**Why check both?** A historical record shows what was observed in the past. The current configuration shows what is configured now. They may differ.

### Step 4 – Document the findings

| Evidence | What I learned |
|---|---|
| Library-load records | Identified the program associated with an unexpected library. |
| Registry-change records | Reviewed changes in time order and distinguished earlier and later values. |
| Local event lookup | The specific historical record was not available on the current VM; the historical Splunk records remained useful. |
| File-association check | Verified the current legitimate configuration using a read-only Windows command. |
| Event message formatting | Text displayed by an event viewer can differ from the original data. |

**What I learned:** Check multiple records before deciding whether suspicious activity occurred. A displayed error message can be a formatting artifact instead of an actual error. Preserve the original evidence, verify with a known-good baseline and document any remaining gaps. This exercise does not establish credential theft or a confirmed production incident.

**References:** [Microsoft Sysmon event descriptions](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events) · [Windows event message formatting](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-identifiers) · [Windows error codes](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-)

## Screenshot evidence and publication scope

[View 11 sanitized screenshots](screenshots/) covering a harmless test-process launch, Ghidra setup, Python installer verification, debugger errors, dependency repair and a successful debugger connection. Course samples, assessment-specific queries, answers, identifiers and results are intentionally excluded, not merely hidden behind renamed files. Original lab screenshots remain private. The screenshots document tool preparation and troubleshooting only; they are not a walkthrough of the paid module.

## Troubleshooting

The following tables consolidate the documented setup, telemetry and scoring issues from this study reference. Work through them in order for the affected tool; confirm the result before continuing.

### 1. Command line, Python and Frida

| Error / issue | Cause or check | Fix |
|---|---|---|
| `Start-Process` not recognized | Command Prompt instead of PowerShell. | Run `powershell` first. See [Start a test process](#step-1--start-your-test-process). |
| Empty PowerShell file path | The path variable was not initialized or does not refer to an existing file. | Set the variable, then use `Test-Path -LiteralPath $dll`. See [Check a PowerShell file path](#check-a-powershell-file-path). |
| `dumpbin` not recognized | The tool is not available in a standard terminal. | Use the Visual Studio Developer Command Prompt or the read-only PowerShell alternative. See [Check library function names](#check-library-function-names). |
| Python package unavailable | Wrong environment or missing package. | Activate the correct environment and verify the package with `python -m pip show PACKAGE`. See [Kali Python commands](#1-kali-linux--command-essentials). |
| `conda` not recognized | A normal terminal may not have Conda initialized. | Open Anaconda Prompt from Start and run `conda --version`. See [Anaconda environment commands](#check-the-existing-environment). |
| `frida` not recognized | Frida may be installed in another environment. | Activate the correct environment, run `python -m pip show frida-tools` and check `frida --version`. See [Verify Frida](#check-the-existing-environment). |
| No Frida output | Check the selected benign process, script path and whether the expected activity occurred. | Verify the process identifier; generate the harmless activity again. See [Attach to the test process](#step-3--attach-to-the-test-process). |

### 2. Windows telemetry and ATT&CK Navigator

| Error / issue | Cause or check | Fix |
|---|---|---|
| No event log results | Collection, retention, permissions or time range may be limiting the result. | Check the log channel and event count before widening the time range. See [Check event log availability](#check-event-log-availability). |
| Splunk shows events outside the incident period | Search time range is set to All time. | Specify the incident start and end dates before reviewing results. |
| Original filename field is blank | The executable may not have original filename metadata, or the field may not be extracted. | Record the observed file name and path; note the missing metadata. |
| Too many registry events in Splunk | Broad time range includes routine Windows changes. | Narrow the investigation time range and review grouped records. |
| Historical event not found in the local Windows log | The event may have been archived, collected elsewhere or aged out. | Review the authorized historical Splunk evidence; do not assume the activity never occurred. |
| Event displays an unexpected error message within a recorded value | Event formatting may substitute a message for a literal token. | Compare the original structured evidence with a known-good configuration rather than guessing. |
| Process Monitor has no matching results | Filter, capture timing or activity categories may not match the event. | Review filters, enable the relevant activity category and repeat a benign test. See [Process Monitor](#step-3--observe-benign-activity-with-process-monitor). |
| Navigator Create button disabled | Check layer variables, Enterprise version and the layer limit. | Use matching Enterprise versions, the displayed layer variables and no more than ten layers. See [Navigator troubleshooting](../../threat-hunt/proactive-threat-hunt-correlation/manual-correlation.md#troubleshooting). |

### 3. Ghidra Windows debugger

| Error / issue | Cause or check | Fix |
|---|---|---|
| `ghidra` not recognized in PowerShell | The command is not available in the current command path. | Locate `ghidraRun.bat` in the actual installation folder and open it using its full path. |
| Launcher command reports a placeholder path not found | The example placeholder was copied literally. | Replace it with the verified launcher path from the local computer. |
| Debugger launch timed out | The terminal error showed that Python could not be located. | Verify the real Python interpreter and set its full path in the launcher. |
| Python resolves to a Store shortcut | A shortcut is not a functioning interpreter. | Use `Get-Command python` or `where.exe python`, then test the installed interpreter with `--version`. |
| Bundled Windows Python package is incompatible | The practice environment had Python 3.13, but Ghidra 11.3.2 bundled a Python 3.12 wheel. | Install a separate compatible 64-bit interpreter for the disposable lab; keep the existing Conda environment intact. |
| Windows debugger engine not found | The launcher is not pointing to a verified compatible engine directory. | Locate `dbgeng.dll` and set the correct engine directory in the launcher. |
| Missing Python compatibility dependency | Required bundled compatibility package was missing. | Install the bundled `setuptools` and other required packages using the selected interpreter; confirm the debugger imports work. |

**Verified outcome:** The practice debugger connected successfully after the interpreter, engine and dependency issues were resolved. Follow the complete [illustrated debugger setup and troubleshooting guide](debugger-setup.md) for the individual commands and screenshots.

### 4. Summiting the Pyramid – Scoring mistakes corrected

| Error / issue | Fix / lesson |
|---|---|
| Confused an application-level observation with a user-mode API observation. | Identify the actual origin of the recorded evidence before choosing the host-model letter. |
| Assigned too much robustness to exact HTTP request metadata. | Treat specific literal values as exact indicators rather than established behavior, and use supporting evidence. |
| Treated the DNS query name as a fixed protocol header field. | Distinguish the DNS question section from its fixed header when selecting the network-model category. |

**What I learned:** Troubleshoot the available evidence before interpreting missing results. Record errors and the resolution, verify fixes using a harmless control, and distinguish a scoring mistake from a tool failure.

## Summary of Findings

- Use the ATT&CK knowledge base to organize behaviors, the Cyber Analytics Repository to find detection examples, the D3FEND framework to research defenses, and Navigator to compare priorities.
- Establish telemetry coverage before interpreting a search result.
- Test detection logic with known benign activity and document what the evidence actually supports.
- Preserve privacy and distinguish intelligence, hypotheses, and verified observations.
- Compare static file information with recorded or live runtime evidence; troubleshoot debugger dependencies before relying on a capture.
- Classify host and network observables using Summiting the Pyramid, link them to reliable telemetry and document evidence limitations.
- Investigate PUA alerts using recorded process, network and file evidence; compare static imports with observed activity.
- Review library-load and registry-change records in chronological order and verify baseline configurations without changing them.

## References

- [Hack The Box Academy – Introduction to Detection Engineering](https://academy.hackthebox.com/course/preview/introduction-to-detection-engineering) — learning context.
- [Hack The Box publication guidelines](https://help.hackthebox.com/en/articles/5188925-streaming-writeups-walkthrough-guidelines).
- [MITRE ATT&CK](https://attack.mitre.org/) · [MITRE Cyber Analytics Repository](https://car.mitre.org/) · [MITRE D3FEND](https://d3fend.mitre.org/) · [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
- [Microsoft Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent) · [Sysmon event descriptions](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).
- [Ghidra Debugger](https://ghidra.re/ghidra_docs/GhidraClass/Debugger/A1-GettingStarted.html) · [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon) · [Python 3.12.10](https://www.python.org/downloads/release/python-31210/).
- [Frida JavaScript application programming interface](https://frida.re/docs/javascript-api/) · [FreeRDP on Kali](https://www.kali.org/tools/freerdp3/).

[Detection Engineering index](../README.md) · [Repository home](../../README.md)
