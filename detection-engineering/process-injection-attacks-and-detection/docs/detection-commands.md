# Defensive analysis command reference

Run only in an authorized training or investigation environment. Examples use an already-running lab process or previously collected data. Replace placeholders with an observed PID or path. Do not run injection samples or change security settings merely to produce an event. Commands that build, deploy, execute or conceal injection payloads are intentionally not reproduced.

**Completed-module supplement:** [Skills assessment evidence-collection workflow](skills-assessment-defensive-workflow.md) and [troubleshooting commands and fixes](../troubleshooting/errors-and-fixes.md).

## A. Navigate and identify evidence (Windows PowerShell)

### 1. Locate the lab tools folder
```powershell
cd C:\injection\tools
```
Changes the working directory.

### 2. List files
```powershell
Get-ChildItem
```
Displays filenames and basic properties.

### 3. Inspect a running process
```powershell
Get-Process -Name notepad
```
Displays matching processes and PIDs. Process names and IDs are not permanent identifiers.

### 4. Retrieve existing process metadata
```powershell
Get-CimInstance Win32_Process -Filter "Name='notepad.exe'" | Select-Object Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine
```
Returns process and parent identifiers, image path, and command line where permitted. Treat command lines as potentially sensitive.

### 5. Hash an existing file without running it
```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath '<path-to-evidence-file>'
```
Creates a fingerprint of the exact file contents. Preserve the original and compare hashes after a copy.

## B. Inspect existing Windows telemetry

### 6. List available event providers
```powershell
logman query providers
```
Lists ETW providers; it does not start a trace.

### 7. Inspect the Windows kernel-process provider metadata
```powershell
logman query providers Microsoft-Windows-Kernel-Process
```
Displays provider information. Availability and access vary.

### 8. Read existing Sysmon events
```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1,7,8,10,25} -MaxEvents 100
```
Retrieves recent process creation, module load, remote thread, process access and tampering events if the provider is installed and configured. This is a supplemental analyst query, not an assertion that every event is enabled.

### 9. Export existing Sysmon log to a new evidence file
```powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational Sysmon.evtx
```
Creates an EVTX copy for review. Use a new artifact name if that file already exists; retain originals. The course also discussed `wevtutil im` (registering an event manifest), but this modifies configuration and is outside read-only collection.

### GUI reference

Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational.  
Use **Filter Current Log** to inspect the relevant event IDs. Export relevant records and retain event timestamps and identifiers.

ETW-TI: rely on existing authorized collection such as Sealighter-TI; its restricted provider may be unavailable to an ordinary session.

## C. Inspect process memory using preinstalled defensive tools

The following commands query or scan existing lab processes. Verify tool provenance and version using help first. Scanners can generate sensitive findings; avoid uploading memory dumps.

### 10. Moneta help
```powershell
.\Moneta64.exe --help
```
Lists available scan options.

### 11. Moneta indicator scan
```powershell
.\Moneta64.exe -m ioc -p <PID>
```
Scans the selected process for unusual memory characteristics.

### 12. Moneta detailed memory view
```powershell
.\Moneta64.exe -m * -p <PID> -v detail
```
Lists detailed memory observations for the selected PID. Check permissions, region types and module backing against a baseline.

### 13. PE-sieve help/default invocation
```powershell
.\pe-sieve64.exe
```
Displays tool usage when no PID is provided. Use the installed version's documentation before a scan.

### 14. PE-sieve targeted scan
```powershell
.\pe-sieve64.exe /pid <PID>
```
Searches the authorized process for suspicious in-memory changes; scanner findings need validation. Tool defaults may create output files; store them locally as potentially sensitive evidence. The course also discussed shellcode scan options and dump modes; those are not necessary for this quick reference.

### 15. Hollows Hunter targeted scan
```powershell
.\hollows_hunter64.exe /pid <PID>
```
Looks for suspicious in-memory implants and altered images. Use the tool's documentation to understand the report and secure any output. The course also described selection by process name (`/pname`) and relative process age (`/ptimes`).

### 16. Import the provided defensive PowerShell script
```powershell
Import-Module .\Get-InjectedThread.ps1
```
Loads the reviewed, lab-provided detection function. Do not download or run an unverified replacement.

### 17. Inspect existing thread memory characteristics
```powershell
Get-InjectedThread | Format-List *
```
Displays detailed detection records. Look at process, thread, permissions, region type and Size; a finding is a lead, not definitive proof. Use only authorized isolated lab processes.

## D. Ghidra and debugger observation

- **Ghidra:** Open the existing project; import an evidence copy if needed; perform static auto-analysis; review Memory Map, Symbol Tree, Defined Strings and Decompiler. No target program execution is needed. Search existing labels or values to document evidence already identified.
- **x64dbg:** `bp <function-name>` creates an observation breakpoint. The lab screenshot documented three enabled breakpoints (VirtualAlloc, WriteProcessMemory, CreateRemoteThread) and zero hits. Do not use the debugger to optimize or repair an injection routine. Record current state and call stack.
- **WinDbg:** `bl` lists breakpoints, `k` shows a call stack, `lm` lists loaded modules. Use debugger observations from an authorized analysis session or dump, rather than running unknown code.

## E. Other tools encountered

| Tool | Defensive use |
|---|---|
| Process Hacker / System Informer | Existing process, thread, module and memory views |
| Process Explorer / Task Manager | Process tree, paths, PID, resource and signature context |
| Process Monitor (ProcMon) | Review already captured filesystem, registry and process/thread activity |
| API Monitor | Observe API activity in authorized test captures |
| CFF Explorer / PE-bear | Inspect PE headers, sections and metadata without executing a file |
| Speakeasy | Conceptual offline emulation for analysis of existing artifacts; no sample-run recipe |
| JonMon | Correlate process access, allocation, thread context and APC events |
| Elastic Security | Review endpoint behavioral alerts and determine supporting evidence |
| Atomic Red Team | Course covered structured test definitions, prerequisites and detection validation; use documentation and approved organizational procedures rather than executing injection tests from this reference |

These examples are the defensive commands from the supplied lab material plus clearly identified supplemental investigation commands. Payload creation, compiler configurations for injection samples, attack-execution commands, and anti-detection procedures are excluded.
