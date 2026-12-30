# Introduction to Dynamic Analysis with WinDbg

[Back to Dynamic Analysis](../README.md) · [Detection Engineering reference](../../detection-engineering/detection-engineering-cheat-sheet/README.md)

**Training status:** In progress  
**Professional development update:** December 29, 2026 (HST)  
**Training provider:** Hack The Box Academy

**What is dynamic analysis?** Dynamic analysis examines software behavior during execution or through a previously recorded session. For example, an analyst can review a recording of a harmless application to understand which supporting libraries were used and what activity occurred.

**Scope:** Authorized training and defensive analysis. Public examples use benign software or fictional data. Lab assessments, answers, addresses, credentials, recordings and proprietary screenshots remain private.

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

**Why it matters:** A loaded library and an imported function are useful investigation clues, but neither confirms that a specific function executed.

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

**Why it matters:** Understanding memory and execution helps analysts distinguish normal behavior from unusual activity. An executable memory region alone does not establish malicious intent.

## Step 3 – Interpret program communication

**What is Remote Procedure Call (RPC)?** RPC allows one program to request a service or task from another program, locally or over a network.

**Example:** An IT management application requests system information from a Windows service.

| Key term | What it means |
|---|---|
| IP address | Identifies a network destination. |
| Port | Identifies a communication endpoint on a device. |
| Connection attempt | A program requests communication with another endpoint. |

**What I learned:** Recognize intended network destinations and distinguish a requested connection from a successful connection. Compare recorded network activity with independent endpoint or network evidence before reaching a conclusion.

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

**Example:** Organize a fictional list of program activity by its category to identify the most common event.

**Why it matters:** Filtering reduces unnecessary information and helps analysts focus on relevant evidence.

## Step 5 – Review recorded activity with Time Travel Debugging

**What is TTD?** Time Travel Debugging allows an analyst to move through a recorded execution history and inspect earlier or later observations without rerunning the original program.

**What I learned:**

- Review timelines and recorded function calls.
- Interpret recorded reads, writes and memory allocations.
- Compare the order of recorded events.
- Distinguish a filename or memory marker from confirmed program execution.
- Preserve relevant evidence and document uncertainty.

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

**Example:** A reviewed read-only script summarizes the names of loaded modules in a harmless test application.

**Why it matters:** Repeatable checks save time and improve consistency. Script results still require human review; an unusual observation is a clue, not a confirmed threat. Review scripts before execution.

## Troubleshooting

| Issue | Resolution |
|---|---|
| PowerShell reports `lm` is not recognized. | Enter debugger commands in the WinDbg Command window, not PowerShell. |
| Module address changes. | Check the current session's module listing rather than relying on an earlier address. |
| A command option is unavailable. | Use the installed debugger's help and verify supported syntax. |
| Results are missing or incomplete. | Check the selected session, available symbols and recording coverage; document limitations. |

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
