# Introduction to Dynamic Analysis with WinDbg

[Back to Dynamic Analysis](../README.md) · [Detection Engineering reference](../../detection-engineering/detection-engineering-cheat-sheet/README.md)

**Training status:** In progress  
**Professional development update:** December 29, 2026 (HST)  
**Training provider:** Hack The Box Academy

**What is dynamic analysis?** Dynamic analysis examines software behavior during execution or through a previously recorded session. For example, an analyst can review a recording of a harmless application to understand which supporting libraries were used and what activity occurred.

**Scope:** Authorized training and defensive analysis. Public examples use benign software or fictional data. Lab assessments, answers, addresses, credentials, recordings and proprietary screenshots remain private.

## Completed local practice – December 29, 2026

- Installed and verified WinDbg offline (version 1.2612.1001.0).
- Confirmed training file fingerprints, inspected a harmless Windows program and reviewed a saved TTD recording.
- Documented 22 recorded events, two threads and an evidence-backed learning workflow.

[Offline setup and TTD practice](offline-practice.md) · [34 annotated screenshots](screenshots/README.md)

## WinDbg command reference

[View the complete beginner-friendly command and terminology reference](commands.md), organized into 10 categories with short overviews of commands, options, expressions and API names used during training. Lab-specific assessment details remain private.

## Tools and software used

| Tool | What it does | How it supported my learning |
|---|---|---|
| WinDbg | Microsoft's Windows debugger. | Examined running programs, modules, memory information and debugger events. |
| Ghidra | A static analysis and reverse engineering tool. | Compared file structure, imported functions and code with debugger observations. |
| Windows PowerShell | A command-line environment for Windows administration. | Helped distinguish operating-system commands from debugger commands. |
| Time Travel Debugging (TTD) | Records and replays a program's activity. | Reviewed recorded calls, memory activity and event sequence. |
| LINQ | A way to filter, organize and count information. | Organized debugger results for easier interpretation. |
| JavaScript | A scripting language supported by WinDbg. | Learned how scripts can automate repetitive analysis and reporting tasks. |

## Step 0 – Prepare the analysis environment

- Work only in an authorized, isolated training environment. Use a known harmless program or a previously recorded trace.
- Use the Kali or Parrot terminal for Remote Desktop; enter the lab credentials only in the authorized session.
- Open **View → Command** in WinDbg. Enter one command at a time; omit the debugger prompt.
- Check the selected process and current session before interpreting results.

**Ghidra vs. WinDbg:** Ghidra helps inspect a file without running it. WinDbg helps examine the state of a running program or recorded execution. In Ghidra, the Imports, Functions and Defined Strings views provide useful static evidence.

**Why it matters:** Static clues and observed behavior complement one another. A static reference does not establish execution.

## Step 1 – Identify the program and its supporting libraries

**What are imports and exports?** An import is a function a program references in another library. An export is a function or other named entry a module makes available to outside code.

Use the **WinDbg Command** window in an authorized, benign Notepad session. A prompt such as `0:000>` indicates the debugger is ready. Do not type the prompt itself.

| Command | What it does |
|---|---|
| `lm` | Lists loaded programs and supporting libraries. |
| `lm m notepad` | Shows the loaded Notepad module when present. |
| `lmvm notepad` | Displays details about that module. |
| `!dh -f notepad` | Displays the executable's file header information. |

**Example:** A document editor may load a Windows library to display its interface.

| Key term | Short overview |
|---|---|
| PE header | Describes how a Windows executable or DLL is organized. |
| Section | A named part of a file that contains code, data or other information. |
| Import Name Table | Identifies external functions referenced by the program. |
| Import Address Table | Holds addresses used for imported functions in the loaded image. |
| Symbol | A readable label that helps identify a function or data location. |
| Base address | The starting memory location of a loaded module. |

**Why it matters:** A loaded library and an imported function are useful investigation clues, but neither confirms that a specific function executed. An exported function is available to other code, not proof of a call.

## Step 2 – Understand memory, threads and execution

| Key term | What it means | Everyday example |
|---|---|---|
| Memory region | A reserved area of computer memory. | A photo editor keeps an image in working memory. |
| Heap | Memory a program requests and releases as needed. | A document editor reserves room for a large document. |
| Thread | An individual stream of work inside a program. | A browser can load a page while responding to user input. |
| Register | A small storage slot used by the processor. | A calculator temporarily holds values during a calculation. |
| Call stack | A record of active function calls and how the program reached its current point. | A document editor calls a saving function while saving a file. |
| Breakpoint | A controlled pause in a debugging session. | A developer pauses a harmless test program to examine its state. |
| SizeOfImage | Memory size of the mapped executable image, including its headers and sections. | A loaded application occupies a defined image region in memory. |

In the **WinDbg Command** window, with a benign program paused:

| Command | What it does |
|---|---|
| `~` | Lists threads. |
| `k` | Shows the current call stack. |
| `r` | Displays processor registers. |
| `!address -summary` | Summarizes memory regions. |

| Additional term | Short overview |
|---|---|
| PID | The number identifying a running process during its lifetime. |
| RIP / instruction pointer | Identifies the current instruction on an x64 processor. |
| RSP / stack pointer | Identifies the current stack position on an x64 processor. |
| TEB | Stores Windows information about an individual thread. |
| XMM registers | Hold vector or floating-point data used in calculations. |
| Read, write, execute permissions | Describe allowed actions on a memory region. |

**Why it matters:** Understanding memory and execution helps analysts distinguish normal behavior from unusual activity. An executable memory region alone does not establish malicious intent. An observed breakpoint hit describes only the selected run.

## Step 3 – Interpret program communication

**What is Remote Procedure Call (RPC)?** RPC allows one program to request a service or task from another program, locally or over a network.

**Example:** An IT management application requests system information from a Windows service.

| Key term | What it means |
|---|---|
| IP address | Identifies a network destination. |
| Port | Identifies a communication endpoint on a device. |
| Connection attempt | A program requests communication with another endpoint. |

**What I learned:** Recognize intended network destinations and distinguish a requested connection from a successful connection. IPv4 and IPv6 are different address formats. Port values may be displayed in hexadecimal; use the correct format when reading evidence.

**Example:** A harmless local test service accepts connections on port 8080. A recorded request to that port identifies the intended endpoint, not proof of a successful exchange.

Compare recorded activity with independent endpoint or network evidence before reaching a conclusion.

**Why it matters:** A destination found in memory or supplied to a function does not independently establish that data was transferred.

## Step 4 – Explore debugger information and filter results

**What is the debugger data model?** An organized view of information about a debugging session, such as the current process, modules and threads.

In the **WinDbg Command** window, using a benign program:

| Command | What it does |
|---|---|
| `dx` | Opens the debugger's data model view. |
| `dx @$curprocess.Name` | Displays the current process name. |
| `dx @$curprocess.Threads.Count(),d` | Counts threads and displays the result in decimal. |

| LINQ term | What it does |
|---|---|
| Where | Keeps records matching a condition. |
| Select | Chooses fields for display. |
| Count | Totals matching records. |
| GroupBy | Organizes related records into groups. |
| OrderBy | Sorts records. |

**How it works:** The debugger data model behaves like a collection of nested folders. Expand the process or thread object to view more detail. Recursion depth controls how far the display expands. A grid makes collections easier to review.

**Example:** In a benign debugging session, display the names of loaded modules in the **WinDbg Command** window:

```text
dx @$curprocess.Modules.Select(m=>m.Name)
```

**Overview:** Selects only the module names, making a long list easier to read. Use the command reference for other filtering and counting options.

**Important:** Process environment values, command-line arguments and memory can contain private information. Do not publish raw output.

**Why it matters:** Filtering reduces unnecessary information and helps analysts focus on relevant evidence.

## Step 5 – Review recorded activity with Time Travel Debugging

**What is TTD?** Time Travel Debugging allows an analyst to move through a recorded execution history and inspect earlier or later observations without rerunning the original program.

**What I learned:**

- Use the trace timeline to review and navigate recorded events.
- Interpret recorded reads, writes and heap allocations. Count events rather than confusing a list index with a count.
- Distinguish total calls from the number of unique function names, and reported success from an attempted operation.
- Review event sequence and time positions. In TTD memory records, an instruction pointer represents a code location, not a network IP address.
- Recognize file-format clues such as a PE header or .NET metadata without assuming a complete, valid executable or confirmed execution.
- Treat readable filenames as clues; a filename is not proof of the program's identity.
- Preserve relevant evidence and document uncertainty.

| Term | Short overview |
|---|---|
| Memory read | A recorded operation that retrieves data from memory. |
| Memory write | A recorded operation that changes stored data. |
| Heap allocation | A recorded request for working memory. |
| Return value | The value reported after a function finishes. |
| Timestamp / trace position | Identifies when an event occurred in a recording. |
| File signature | A recognizable marker that suggests a file format. |
| .NET metadata | Structured information about a managed program, such as types and assembly details. |

**Navigation:** In a benign trace, the Timelines view can display recorded function calls or memory activity. Use the [command reference](commands.md#5-breakpoints-and-navigation) for general navigation.

**Example:** Review a recording of a harmless document editor to understand the order of opening, editing and saving a document.

**Why it matters:** Recorded activity can clarify how an event occurred and improve the accuracy of an investigation. A recording covers only the captured session.

## Step 6 – Understand debugger scripting

**What is debugger scripting?** Scripting automates repetitive debugger checks and helps organize results for analyst review.

| Key term | What it means |
|---|---|
| JavaScript debugger script | Adds reusable analysis or display features. |
| Script loading | Registers a reviewed script with the debugger. |
| Script execution | Runs a reviewed script's intended actions. |
| Script unloading | Removes script extensions from the debugger. |

**What I learned:** JavaScript can extend the debugger data model with additional display fields, organize repeated checks and capture observations for analyst review. A command-line field is text describing how a program was started; it may be stored through a pointer to text.

**Example:** A reviewed read-only script summarizes the names of loaded modules in a harmless test application, rather than requiring the analyst to repeat the same inspection manually.

**Validation:** Confirm the selected process and check the script's output against an independent debugger or event-log observation. A script flag or configured breakpoint alone is not proof of execution.

**Why it matters:** Repeatable checks save time and improve consistency. Script results still require human review; an unusual observation is a clue, not a confirmed threat. Review scripts before execution.

## Troubleshooting

| Issue | Resolution |
|---|---|
| PowerShell reports `lm` is not recognized. | Enter debugger commands in the WinDbg Command window, not PowerShell. |
| Module address changes. | Check the current session's module listing rather than relying on an earlier address. |
| A command option is unavailable. | Use the installed debugger's help and verify supported syntax. |
| Results are missing or incomplete. | Check the selected session, available symbols and recording coverage; document limitations. |
| Memory is unavailable. | Confirm the selected session and recording position; report missing evidence rather than guessing. |
| No runnable debuggees. | Confirm the benign process has not exited; a recorded trace can be reopened without relaunching the original program. |
| A filter reports an unsupported method or missing property. | Inspect the object's available fields first and use a simpler view. |
| A library breakpoint is pending. | A pending symbolic breakpoint has not yet resolved; distinguish the configured stop from an observed hit. |

## Key accomplishments and skills developed

- Windows executable and module investigation.
- Interpretation of memory, registers, threads and call stacks.
- RPC and network communication evidence review.
- Data-model exploration and LINQ-based result organization.
- Time Travel Debugging and recorded activity analysis.
- JavaScript scripting fundamentals and repeatable investigation checks.
- Evidence validation, documentation and defensive interpretation.

## Why it matters

WinDbg strengthens detection engineering and incident response by helping analysts understand program behavior, evaluate suspicious activity and connect technical findings with security monitoring evidence. Combining static analysis with recorded observations helps reduce false conclusions and supports more reliable detections.

## References

- [Hack The Box Academy: Introduction to Dynamic Analysis with WinDbg](https://academy.hackthebox.com/course/preview/introduction-to-dynamic-analysis-with-windbg)
- [Microsoft Learn: WinDbg user-mode debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/getting-started-with-windbg)
- [Microsoft Learn: WinDbg overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windbg-overview)
- [Microsoft Learn: Time Travel Debugging](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview)
- [Microsoft Learn: JavaScript debugger scripting](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/javascript-debugger-scripting)
