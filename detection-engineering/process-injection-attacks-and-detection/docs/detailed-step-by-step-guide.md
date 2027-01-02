# Process Injection Attacks and Detection – Detailed Step-by-Step Defensive Guide

[Module overview](../README.md) | [Detection Engineering](../../README.md) | [Portfolio home](../../../README.md)

**Status: Completed — 100% (31 of 31 sections, January 1, 2027 HST)**  
**Training:** Hack The Box Academy, Detection Engineer learning path  
**Professional development:** 8 hours on December 30, 2026 (HST)  
**Environment:** Authorized HTB Windows lab, accessed from a Kali Linux VM  
**Final section:** Skills Assessment (Section 31, completed)

## Guide navigation

- [1. Lab artifacts](#step-1--identify-the-lab-artifacts)
- [2. Process inventory](#step-2--review-the-process-inventory)
- [3. Account creation](#step-3--review-account-creation-records)
- [4. Group membership](#step-4--review-local-group-membership-changes)
- [5. Account state](#step-5--verify-account-state)
- [6. Process telemetry](#step-6--correlate-recorded-process-activity)
- [7. Sealighter telemetry](#step-7--locate-sealighter-telemetry)
- [8. Memory evidence](#step-8--interpret-existing-memory-evidence)
- [9. APC injection](#step-9--understand-apc-injection-from-a-defenders-perspective)
- [10. Local injection](#step-10--understand-local-self-process-injection)
- [11. Remote DLL injection](#step-11--understand-remote-dll-injection-t1055001)
- [12. Thread execution hijacking](#step-12--understand-thread-execution-hijacking-t1055003)
- [13. TLS callback injection](#step-13--understand-tls-callback-injection-t1055005)
- [14. Section view mapping](#step-14--understand-section-view-mapping-injection)
- [15. PE injection](#step-15--understand-portable-executable-injection-t1055002)
- [16. Process hollowing](#step-16--understand-process-hollowing-t1055012)
- [17. Reflective code loading](#step-17--understand-reflective-code-loading-t1620)

- [Final assessment: defensive investigation workflow](skills-assessment-defensive-workflow.md)
- [Troubleshooting and fixes](../troubleshooting/errors-and-fixes.md)

## Expanded study reference

A consolidated beginner-friendly reference now covers all 11 module topics, preserving the defensive emphasis of this portfolio.

| Document | What it covers |
|---|---|
| [Step-by-step cheat sheet](cheat-sheet.md) | Process injection concepts, memory, detection workflows and assessment preparation |
| [Defensive command reference](detection-commands.md) | Individual commands with plain-language explanations |
| [Windows and API vocabulary](vocabulary.md) | Glossary of process, thread, memory and API terminology |
| [Detection and MITRE ATT&CK mapping](detection-mapping.md) | Event IDs, telemetry, and evidence-supported technique classification |
| [Sanitized lab findings](../evidence/lab-findings.md) | Debugger, static analysis and memory-detection observations |
| [References and scope](references.md) | Sources, coverage and evidence limitations |

## 1. What is process injection?

Process injection is a technique that causes an existing program to run unwanted code. A security analyst looks for unusual activity involving running programs, their memory, or their threads, and compares that activity with other evidence.

**Thread execution hijacking (TEH):** Abuse of a running program's existing thread (a worker inside a program).

**Asynchronous Procedure Call (APC) injection:** Abuse of a normal Windows task-scheduling feature to make an existing program perform unauthorized tasks.

This guide documents my defensive investigation and training progress. It does not provide injection implementations, payloads, credentials, or lab answer keys.

## 2. Module completion and accomplishments

| HTB section | Status | Accomplishment |
|---|---|---|
| TEH – Implementation and Debugging | Completed | Examined lab artifacts and correlated recorded Windows account, group, and process evidence. |
| TEH – Detection Opportunities | Completed | Identified the Sealighter log and reviewed a memory-related event; the first detection exercise was verified. |
| Intro to APC Injection | Completed | Learned how misuse of Windows scheduling can lead to unexpected program behavior and what defenders should investigate. |
| APC and TLS callback detection | Completed | Reviewed process, scheduling, PE metadata and existing risk indicators. |
| Section View Mapping, PE Injection, Process Hollowing | Completed | Studied ETW-TI, JonMon, memory scanners and process tampering telemetry. |
| Reflective Code Injection and Detections | Completed | Reviewed Ghidra static analysis and Get-InjectedThread detection evidence. |
| Skills Assessment (Section 31) | Completed | Correlated endpoint and DNS telemetry, reviewed file-creation artifacts, and validated the final assessment through HTB Academy. |

The course completion screen verified successful module completion on January 1, 2027 HST and displayed a +200 reward. All 31 sections, including the final skills assessment, were completed. The [final assessment workflow](skills-assessment-defensive-workflow.md) and [troubleshooting record](../troubleshooting/errors-and-fixes.md) document the defensive process and lessons learned.

## 3. Tools and evidence sources

| Tool or source | Purpose |
|---|---|
| Kali Linux VM | Access the authorized lab environment. |
| Windows PowerShell | Read recorded events and inspect the existing system state. |
| Windows Security log | Review account creation and local group membership changes. |
| Sysmon | Review recorded process activity. |
| Sealighter / Windows threat-intelligence telemetry | Examine recorded memory-related activity. |
| MITRE ATT&CK | Classify the behavior for defensive reporting. |

## 4. Step-by-step defensive investigation

All examples below are read-only. Use them only on a system you are authorized to inspect.

### Step 1 – Identify the lab artifacts

```powershell
Get-ChildItem
```

**What it does:** Lists files and folders in the current location.

**What I learned:** Identify the available lab material and understand its purpose before interpreting the evidence. A file name alone does not prove malicious behavior.

### Step 2 – Review the process inventory

```powershell
Get-Process | Select-Object ProcessName, Id
```

**What it does:** Lists running programs and their process IDs.

**What I learned:** A process ID identifies a currently running process. Take a baseline and use recorded evidence when reconstructing earlier activity; processes may have exited and IDs can be reused.

### Step 3 – Review account creation records

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} -MaxEvents 20 |
    Select-Object TimeCreated, Id
```

**What it does:** Finds recent Windows audit records of new user accounts. Review the relevant event in Event Viewer with sensitive details protected.

**Result:** One relevant account-creation event was observed in the lab. Its account identifier was used to correlate other records.

### Step 4 – Review local group membership changes

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4732,4733,4735} -MaxEvents 20 |
    Select-Object TimeCreated, Id
```

**What it does:** Finds recorded additions, removals, or changes involving local security groups.

**Result:** Two Event ID 4732 records showed that the same new lab account was added to the local Users and Administrators groups. The records shared a timestamp with the account-creation event and the member identifier matched.

**Why it matters:** Unexpected administrator membership can indicate an unauthorized privilege change. Legitimate administrators also create accounts, so verify the approved change and the surrounding context.

### Step 5 – Verify account state

```powershell
Get-LocalUser | Select-Object Name, Enabled, PasswordLastSet
```

**What it does:** Shows existing local accounts, whether they are enabled, and when passwords were last set.

**Result:** The new lab account was later confirmed enabled, and its password-set timestamp was recorded. This is an account-state check, not a password recovery procedure. No credentials are collected or published.

### Step 6 – Correlate recorded process activity

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Sysmon/Operational'
    Id=1
} -MaxEvents 20 | Select-Object TimeCreated, Id
```

**What it does:** Lists recent process-creation event timestamps from Sysmon.

**What I learned:** Compare Security and Sysmon records around the same event time. Use stable process identifiers and corroborating records when available. A timestamp match alone does not establish that one event caused another. Redact sensitive command-line details before sharing evidence.

### Step 7 – Locate Sealighter telemetry

```powershell
Get-WinEvent -ListLog * -ErrorAction SilentlyContinue |
    Where-Object { $_.LogName -match 'Sealighter|Threat.Intelligence' } |
    Select-Object LogName, RecordCount
```

**What it does:** Finds available threat-intelligence event logs and shows the number of records.

**Observed result:** Sealighter/Operational was present with 2,071 records at the time of the check.

### Step 8 – Interpret existing memory evidence

**What I did:** Reviewed recorded Sealighter threat-intelligence telemetry for memory-related activity and identified a memory commitment-size field.

**What I learned:** A memory measurement is a clue, not standalone proof of injection. Compare it to the process context, expected software behavior, and other available telemetry. The first detection question was verified in the lab.

### Step 9 – Understand APC injection from a defender's perspective

Normal scheduling is part of legitimate Windows operation. If that behavior is misused, unauthorized work may execute inside an existing program.

![APC Injection: A Defender's View](../diagrams/02_apc_injection_defenders_view_landscape.png)

*Figure 01 — APC injection conceptual overview and defensive warning signs.*

#### APC Injection – Complete Step-by-Step Explanation

**Malicious Intent Overview:** Malware behavior → Misuse of Windows scheduling → Potential unauthorized code execution.

1. **Normal Windows Application:** A legitimate program is running. Its threads carry out its everyday work.
   - **What is a thread?** A thread is a sequence of instructions that carries out work inside a program.
     - **Example:** A word processor's main thread responds when you type or click a button.
   - **What is a worker thread?** A worker thread is a type of thread that often handles background tasks so the program remains responsive.
     - **Example:** A word processor can save your document automatically while you continue typing.
   - **What to look for:** The expected application name, trusted publisher, and normal activity for the program.
2. **APC Task Queue:** Windows uses a task queue to organize work for threads. This is a normal and legitimate feature.
   - **What is a task queue?** A list of tasks waiting to be handled.
     - **Example:** When you send three documents to a printer, the print queue organizes the print jobs so the printer can handle each document when ready.
   - **What to look for:** Recorded scheduling or thread activity that differs from normal application behavior. Normal APC activity alone is not suspicious.
3. **Unexpected Task:** Malicious activity can misuse Windows scheduling, causing a legitimate program to perform unauthorized work.
   - **Example:** A calculator application suddenly attempts to access private documents instead of performing calculations.
   - **What to look for:** A program accessing sensitive files or performing actions outside its normal purpose.
4. **Observe Warning Signs:** Security tools monitor unusual program access, suspicious memory activity, and unexpected thread behavior. Unusual activity may indicate program misuse.
   - **Unusual program access**
     - **Example:** An unfamiliar program unexpectedly tries to access a running application.
   - **Suspicious memory activity**
     - **Example:** A normally predictable program shows an unexplained change in its memory activity.
   - **Unexpected thread behavior**
     - **Example:** A word processor suddenly performs an activity unrelated to editing documents.
   - **Example interpretation:** Security tools flag unusual events for investigation. A warning sign alone does not prove malware is present.
   - **What to look for:** Security alerts or recorded evidence of unusual access, memory activity, or thread behavior occurring together.
5. **Correlate and Investigate:** A security analyst reviews process, memory, and thread evidence together to determine whether the activity is legitimate or malicious.
   - **What is legitimate activity?** Normal, authorized activity that serves an intended purpose.
     - **Example:** An approved antivirus program scans files to protect a computer.
   - **What is malicious activity?** Unauthorized activity intended to cause harm, steal information, or compromise security.
     - **Example:** Malware secretly collects a person's private files.
   - **What to look for:** Matching timestamps and related evidence across security logs, endpoint alerts, and approved activity records.

**Key takeaway:** APC injection misuses a legitimate Windows feature. One warning sign alone is not proof of an attack.

### Step 10 – Understand Local (Self) Process Injection

#### Local Process Injection (Self Injection) – Complete Step-by-Step Explanation

**Malicious Intent Overview:** Unexpected code inside a program → Abnormal memory or thread activity → Potential unauthorized behavior.

1. **Normal Windows Application:** A legitimate program uses its own memory and threads for everyday tasks.
   - **What is local process memory?** Memory assigned to a single running program.
     - **Example:** A browser keeps open tabs and page content in its own memory.
   - **What to look for:** The expected process name, publisher, normal memory usage and behavior.
2. **Unexpected Code or Data:** A program contains code or data that may not be part of its expected functions.
   - **What is shellcode?** Compact machine-level instructions that can be embedded in data. Its presence does not prove execution.
     - **Example:** A memory scanner identifies an unusual executable region in a program.
   - **What to look for:** Private executable memory and unexpected regions, compared with a known-good baseline.
3. **Unusual Thread Activity:** A thread may operate from a location outside the expected executable or library.
   - **What is a thread start address?** The recorded location where a thread begins its work.
     - **Example:** A scanner reports a thread associated with an unrecognized memory region.
   - **What to look for:** Start address, call stack, region type and associated module.
4. **Observe Warning Signs:** Security tools may flag unexpected executable memory or irregular thread activity.
   - **What is an indicator?** An observation that suggests something should be investigated.
     - **Example:** A memory scanner flags a writable and executable page in an ordinary application.
   - **What to look for:** Unexpected permissions, suspicious call stacks and independent endpoint evidence.
5. **Correlate and Investigate:** Compare the observation with legitimate software behavior and other logs.
   - **What is a baseline?** A record of normal behavior used for comparison.
     - **Example:** A legitimate browser may generate executable memory during normal operation.
   - **What to look for:** Multiple related findings, process context and timestamps.

**Key takeaway:** Local injection concerns activity within the same program. Executable memory alone is not proof of malware.

### Step 11 – Understand Remote DLL Injection (T1055.001)

#### Remote Dynamic-link Library Injection – Complete Step-by-Step Explanation

**MITRE ATT&CK:** [T1055.001 – Remote DLL Injection](https://attack.mitre.org/techniques/T1055/001/)

**What is Remote DLL Injection?** A technique in which code from a DLL is made to run inside another process.

**Example:** A normally trusted Notepad process is found using an unexpected library. An analyst reviews the library's origin and process activity.

**Malicious Intent Overview:** Unexpected interaction between programs → Suspicious library activity → Potential unauthorized code execution.

1. **Normal Program and Shared Libraries:** Windows programs commonly use DLLs to perform everyday functions.
   - **What is a DLL?** A library of reusable code that several programs can use.
     - **Example:** Different applications use a shared Windows printing library.
   - **What to look for:** Expected module paths, trusted publishers and legitimate software behavior.
2. **Unexpected Process Interaction:** A program may interact with another running process. Such interactions can be legitimate or suspicious.
   - **What is process access?** A request to inspect or interact with a running program.
     - **Example:** A debugger requests access to a process it is authorized to inspect.
   - **What to look for:** Existing Sysmon Event 10 records, source/target process identity and context.
3. **Unusual Library Activity:** A library may appear in a process that does not normally use it.
   - **What is an image-load event?** A record of an executable or library loaded into a process.
     - **Example:** An endpoint sensor records an unsigned library loaded by a normally trusted application.
   - **What to look for:** Sysmon Event 7 where enabled, module signature and file path.
4. **Observe Warning Signs:** A security sensor may record unexpected remote-thread or memory activity.
   - **What is a remote thread?** A stream of work associated with another process.
     - **Example:** Sysmon records that one application created a thread in another.
   - **What to look for:** Sysmon Event 8, memory-scanner findings and any related access events.
5. **Correlate and Investigate:** Compare the records and check whether legitimate administration or software explains them.
   - **What is correlation?** Connecting related evidence by process, time and other identifiers.
     - **Example:** The same source and target appear in process-access and thread records near the same time.
   - **What to look for:** ProcessGuid, timestamps, signer, file information and supporting telemetry.

**Key takeaway:** Remote DLL injection involves an unexpected library in another process. A DLL or remote-thread event alone does not prove malicious intent.

### Step 12 – Understand Thread Execution Hijacking (T1055.003)

#### Thread Execution Hijacking (TEH) – Complete Step-by-Step Explanation

**MITRE ATT&CK:** [T1055.003 – Thread Execution Hijacking](https://attack.mitre.org/techniques/T1055/003/)

**What is Thread Execution Hijacking?** Misuse of an existing thread so it performs unauthorized work instead of its normal task.

**Example:** A thread in a trusted application shows unusual execution activity unrelated to its normal purpose.

**Malicious Intent Overview:** Unexpected thread behavior → Altered execution state → Potential unauthorized work.

1. **Normal Windows Thread:** Threads carry out program instructions and keep applications running.
   - **What is a thread?** An individual stream of work inside a program.
     - **Example:** A text editor has a thread to respond to your keyboard.
   - **What to look for:** Expected process and thread activity.
2. **Unexpected Thread State:** A thread's execution state may be changed in ways that do not fit its normal purpose.
   - **What is thread context?** A snapshot of a thread's current instruction location, registers and other state.
     - **Example:** A debugger examines a paused thread to understand what it is doing.
   - **What to look for:** Previously collected thread-context telemetry and unusual changes.
3. **Suspicious Memory Activity:** Unexplained memory activity may accompany unexpected thread behavior.
   - **What is virtual memory?** The address space Windows assigns to a process.
     - **Example:** A document application allocates memory when a large file opens.
   - **What to look for:** Unusual memory regions, protection values and associated process activity.
4. **Observe Warning Signs:** Existing-thread abuse can be difficult to identify with logs that focus on newly created threads.
   - **What is a call stack?** A record showing the chain of function calls in a thread.
     - **Example:** A debugger displays functions involved in an application's current work.
   - **What to look for:** Sysmon 1 and 10, context-related ETW-TI records, JonMon and memory evidence.
5. **Correlate and Investigate:** Review the related process, memory and thread evidence together.
   - **What is telemetry?** Records that describe system activity.
     - **Example:** An endpoint sensor and a memory tool both report unusual activity around the same process.
   - **What to look for:** Source and target identifiers, time, history and legitimate explanations.

**Key takeaway:** TEH affects an existing thread. A missing remote-thread creation event does not rule out suspicious thread behavior.

### Step 13 – Understand TLS Callback Injection (T1055.005)

#### Thread Local Storage (TLS) Callback Injection – Complete Step-by-Step Explanation

**MITRE ATT&CK:** [T1055.005 – TLS Callback Injection](https://attack.mitre.org/techniques/T1055/005/)

**What is TLS Callback Injection?** Misuse of a Windows initialization feature that can cause unexpected code to run as a program starts or its threads initialize.

**Example:** Static analysis reveals an unexpected TLS callback in a modified executable; the analyst corroborates it with other evidence.

**Malicious Intent Overview:** Unexpected executable metadata or initialization behavior → Potential unauthorized work.

1. **Normal Program Initialization:** Windows programs can use callbacks as part of their normal startup and thread lifecycle.
   - **What is Thread Local Storage (TLS)?** Storage that lets each thread keep its own data.
     - **Example:** Two worker threads maintain separate counters without confusing their values.
   - **What to look for:** Expected program structure and metadata.
2. **Normal TLS Callback:** A TLS callback is a routine associated with process or thread lifecycle events.
   - **What is a callback?** A function that is called when an expected event occurs.
     - **Example:** A program initializes thread-specific information automatically.
   - **What to look for:** Presence of metadata, expected signatures and normal behavior.
3. **Unexpected Callback Evidence:** An analyst may encounter unexpected or altered TLS-related metadata in an executable.
   - **What is a PE file?** The standard Windows executable or DLL file format.
     - **Example:** A static analysis tool shows a TLS directory in a PE file.
   - **What to look for:** Read-only PE metadata, unusual differences from a trusted baseline and source provenance.
4. **Observe Warning Signs:** Static findings need corroboration with independently recorded activity.
   - **What is static analysis?** Studying a file without running it.
     - **Example:** Ghidra or PE-bear displays file headers and sections.
   - **What to look for:** Unexpected executable metadata and existing process or endpoint alerts.
5. **Correlate and Investigate:** Compare the file and its observed activity with a trusted version.
   - **What is a file hash?** A fingerprint representing the contents of a file.
     - **Example:** Two file hashes help identify whether two copies are identical.
   - **What to look for:** Hash, signature, timestamp, baseline and corroborating telemetry.

**Key takeaway:** TLS callbacks are legitimate Windows features. Their presence alone is not a security finding.

### Step 14 – Understand Section View Mapping Injection

#### Section View Mapping – Complete Step-by-Step Explanation

**Malicious Intent Overview:** Unexpected relationship between processes and memory views → Potential unauthorized code or data activity.

1. **Normal Shared Memory:** Windows can let multiple processes work with a common memory object.
   - **What is a memory section?** A managed block of memory that may be mapped into one or more processes.
     - **Example:** Two authorized programs share a memory-backed data area.
   - **What to look for:** Expected software purpose and normal mapped regions.
2. **Memory View:** A view is a process's visible range of a memory section.
   - **What is a mapped view?** A process-visible window into a shared section or file.
     - **Example:** Two people view the same shared document through separate windows.
   - **What to look for:** Region type, associated file where applicable and source context.
3. **Unexpected Mapping Activity:** A mapping may be unusual for particular applications or circumstances.
   - **What is a base address?** The starting location of a memory region.
     - **Example:** An analyst records the location reported by a mapping event.
   - **What to look for:** Existing map-view events and source/target process identifiers.
4. **Observe Warning Signs:** An unusual mapped region may need independent corroboration.
   - **What is ETW-TI?** A restricted Windows threat-intelligence event provider.
     - **Example:** A lab sensor records a map-view event that an analyst can review.
   - **What to look for:** ETW-TI map-view telemetry, memory scans and endpoint alerts.
5. **Correlate and Investigate:** Compare the mapping with the normal purpose of the processes.
   - **What is a false positive?** An alert that appears suspicious but has a legitimate explanation.
     - **Example:** Approved software deliberately shares memory for interprocess communication.
   - **What to look for:** Matching records, baseline, process context and evidence of actual anomalous behavior.

**Key takeaway:** Shared memory and mapping are normal mechanisms. Investigate unexpected usage rather than assuming every mapped region is an attack.

### Step 15 – Understand Portable Executable Injection (T1055.002)

#### Portable Executable (PE) Injection – Complete Step-by-Step Explanation

**MITRE ATT&CK:** [T1055.002 – Portable Executable Injection](https://attack.mitre.org/techniques/T1055/002/)

**What is Portable Executable Injection?** A technique in which unexpected executable-format content is made to run inside another process.

**Example:** A memory scanner identifies an unexpected PE-format image in a running application.

**Malicious Intent Overview:** Unexpected executable content in a running process → Image or memory anomaly → Potential unauthorized execution.

1. **Normal Windows Executable:** Windows uses the PE file structure for programs and libraries.
   - **What is a PE?** Portable Executable, the standard layout of a Windows executable or DLL.
     - **Example:** Notepad is a legitimate Windows executable.
   - **What to look for:** File path, architecture, signature and known-good image.
2. **Normal File Structure:** A PE contains code, data and metadata describing how the file is organized.
   - **What is a section?** A labeled portion of a PE file containing code or data.
     - **Example:** Ghidra labels common sections such as code and read-only data.
   - **What to look for:** Section names, permissions and expected metadata.
3. **Unexpected Executable Content:** A memory scanner may report PE-like content not expected in a running process.
   - **What is an in-memory implant?** An unexpected executable-format region found during memory inspection.
     - **Example:** A defensive scanner reports an abnormal image region.
   - **What to look for:** PE-sieve or Hollows Hunter findings, with a known-good comparison.
4. **Observe Warning Signs:** Process relationships and behavior can provide supporting evidence.
   - **What is endpoint detection and response (EDR)?** Security tooling that collects and analyzes endpoint activity.
     - **Example:** Elastic reports a suspicious memory-related behavior alert.
   - **What to look for:** EDR alerts, JonMon process access and independently collected memory records.
5. **Correlate and Investigate:** Check whether the scanner's finding agrees with process and event evidence.
   - **What is corroboration?** Independent observations that support the same conclusion.
     - **Example:** A scanner and an endpoint event timeline both highlight the same process.
   - **What to look for:** Matching identity, timestamp, expected file and memory differences.

**Key takeaway:** An unexpected PE-like memory region warrants investigation. A scanner label is not a definitive compromise verdict.

### Step 16 – Understand Process Hollowing (T1055.012)

#### Process Hollowing – Complete Step-by-Step Explanation

**MITRE ATT&CK:** [T1055.012 – Process Hollowing](https://attack.mitre.org/techniques/T1055/012/)

**What is Process Hollowing?** A technique where a legitimate-looking program contains altered executable content in memory.

**Example:** A process appears to be a trusted Windows application, but its memory image does not match the expected executable on disk.

**Malicious Intent Overview:** Legitimate-looking process → Inconsistent executable image → Potential unauthorized behavior.

1. **Normal Process Identity:** A process usually corresponds to a known executable on disk.
   - **What is an image path?** The location of the executable associated with a process.
     - **Example:** Windows lists the path to a trusted application.
   - **What to look for:** Expected path, signer, process name and parent.
2. **Unexpected Memory Contents:** A process may contain executable memory inconsistent with its associated file.
   - **What is an image mismatch?** A difference between an expected executable image and observed memory content.
     - **Example:** A scanner reports unusual differences for a trusted-looking process.
   - **What to look for:** Known-good file comparisons and memory scan evidence.
3. **Suspicious Process Behavior:** An apparently ordinary process may perform work unrelated to its expected purpose.
   - **What is a parent process?** The program that created another process.
     - **Example:** A browser launches a legitimate helper application.
   - **What to look for:** Parent-child relationship, command-line context and endpoint behavior.
4. **Observe Warning Signs:** Windows telemetry or memory analysis may identify unexpected image changes.
   - **What is process tampering?** A suspicious change to a running process's executable image or state.
     - **Example:** Sysmon records ProcessTampering (Event ID 25).
   - **What to look for:** Event 25 where available, Hollows Hunter, Moneta and related logs.
5. **Correlate and Investigate:** Use independent evidence to establish whether the image difference is malicious or legitimate.
   - **What is a trusted baseline?** A reference file or behavior profile from a verified source.
     - **Example:** A clean copy supplies expected file metadata for comparison.
   - **What to look for:** Verified image, signature, timeline, scanner findings and context.

**Key takeaway:** A trusted-looking process name is not proof that the memory it contains is trustworthy.

### Step 17 – Understand Reflective Code Loading (T1620)

#### Reflective Code Loading and Reflective DLL Injection – Complete Step-by-Step Explanation

**MITRE ATT&CK:** [T1620 – Reflective Code Loading](https://attack.mitre.org/techniques/T1620/)

**What is Reflective Code Loading?** Loading code directly into process memory instead of relying solely on normal file-backed module loading.

**Example:** An analyst observes unusual executable private memory and investigates whether it is associated with reflective loading.

**Malicious Intent Overview:** Unexpected code in process memory → Abnormal region or thread evidence → Potential concealed execution.

1. **Normal Module Loading:** Windows applications ordinarily load libraries using legitimate system mechanisms.
   - **What is a module?** An executable or library associated with a running program.
     - **Example:** Notepad uses a Windows library for system functions.
   - **What to look for:** Expected loaded modules and ordinary image-load telemetry.
2. **Unusual In-Memory Code:** Reflective loading concerns code residing directly in process memory.
   - **What is private memory?** Memory allocated for a process rather than a normal file-backed executable mapping.
     - **Example:** A memory analyzer identifies a private executable region.
   - **What to look for:** Region type, protection and normal application use; not every private page is malicious.
3. **Static Analysis:** An analyst can examine an existing DLL without executing it.
   - **What is Ghidra?** A reverse-engineering tool that displays file structure and code in a readable form.
     - **Example:** Ghidra displays the memory map and symbols of an existing lab DLL.
   - **What to look for:** File architecture, sections, symbols, readable strings and documented observations.
4. **Observe Warning Signs:** An existing thread may be associated with suspicious executable memory.
   - **What is Get-InjectedThread?** A defensive PowerShell function that examines thread-related memory properties.
     - **Example:** The lab tool reports committed private executable memory associated with a Notepad thread.
   - **What to look for:** Memory type, state, protection, region size and related telemetry.
5. **Correlate and Investigate:** Confirm suspicious observations using multiple sources, not just one script.
   - **What is a detection gap?** An event or behavior that a particular sensor may not record.
     - **Example:** A missing image-load event does not establish that no code was loaded.
   - **What to look for:** Sysmon, ETW-TI, memory-scanner findings and a documented timeline.

**Key takeaway:** Reflective loading is an in-memory technique. Correlate findings before confirming suspicious behavior.

## 5. Evidence and results

| Evidence | Recorded observation | Interpretation |
|---|---|---|
| Security 4720 | One relevant account creation | A new local account existed. |
| Security 4732 | Two relevant membership additions | Same account added to Users and Administrators. |
| Local account inventory | Enabled account; password-set timestamp recorded | Confirmed later account state. |
| Sysmon Event 1 | Process-creation evidence reviewed as a correlation source | Helps build a timeline. |
| Sealighter/Operational | 2,071 records at inventory time | Threat-intelligence telemetry was available. |
| Memory-related event | Commitment-size field identified | Relevant memory clue, not independent proof of injection. |
| Final assessment process telemetry | 118 filtered Sysmon events: IDs 1 (20), 8 (12), 10 (86), 25 (0) | Event counts support correlation; they are not counts of injection techniques. |
| DNS activity | DNS query records correlated with associated program names | Suspicious network activity requires additional context and corroboration. |
| File creation records | 301 reviewed Event ID 11 records in the scoped window | Relevant artifacts were identified and inspected without executing them. |

**Evidence limitations:** This is a controlled training environment. Findings reflect the specific lab evidence reviewed, not proof of a real-world incident, validated production detection rules, or live production monitoring.

## 6. Detection opportunities and MITRE ATT&CK

| Behavior | Defensive interpretation | ATT&CK reference |
|---|---|---|
| Unexpected code execution within an existing process | Correlate process and memory evidence | [T1055 – Process Injection](https://attack.mitre.org/techniques/T1055/) |
| Suspicious existing-thread behavior | Compare with expected program activity | T1055 (technique context) |
| Misuse of APC scheduling | Correlate unusual thread and endpoint telemetry | [T1055.004 – Asynchronous Procedure Call](https://attack.mitre.org/techniques/T1055/004/) |
| Unexpected local administrator group membership | Verify account ownership and approved change | Windows Security auditing |

## 7. Evidence-handling checklist

- Capture relevant event type, timestamp, log source, and a concise explanation.
- Use consistent time zones when comparing records.
- Remove host addresses, account identifiers, passwords, session details, and other sensitive information before publishing.
- Share sanitized observations rather than course answers, raw logs, or exploit artifacts.
- Distinguish verified evidence, inferred behavior, and open questions.

## 8. Skills practiced

- Windows event log analysis and process inventory.
- Account creation and privileged group membership correlation.
- Sysmon process telemetry and timeline review.
- Sealighter threat-intelligence log discovery and memory evidence interpretation.
- Thread execution hijacking and APC injection concepts from a defensive perspective.
- Evidence documentation, attack-technique classification, and detection coverage assessment.

## 9. Final assessment and completion

- [Completed practical assessment: 10-step defensive investigation workflow](skills-assessment-defensive-workflow.md)
- [Troubleshooting: observed errors, causes, and fixes](../troubleshooting/errors-and-fixes.md)
- [Sanitized findings and screenshot inventory](../evidence/lab-findings.md)

The module completion was verified through the course completion screen. Preserve original evidence privately, and continue applying the defensive investigation workflow to authorized training and SOC work.

## References

- [Microsoft Learn – Event 4720: A user account was created](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720)
- [Microsoft Learn – Event 4732: A member was added to a security-enabled local group](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732)
- [Microsoft Sysinternals – Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
- [MITRE ATT&CK – Process Injection](https://attack.mitre.org/techniques/T1055/)
- [HTB Academy](https://academy.hackthebox.com/)
