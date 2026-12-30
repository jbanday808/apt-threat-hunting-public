# WinDbg Command Reference

[Back to WinDbg professional development](README.md) · [Dynamic Analysis index](../README.md)

**Purpose:** A concise command reference based on my December 29, 2026 professional development notes. Commands are grouped by purpose, including related variants. Use only an authorized benign application or an approved recorded session. Public documentation omits proprietary lab answers, precise sample offsets, addresses, scripts and sample-specific investigation sequences.

**Where to run commands:** Use the WinDbg **Command** window for debugger commands. A prompt such as `0:000>` indicates WinDbg; do not include it when entering a command. Kali terminal and PowerShell commands are explicitly labeled. Verify the command's options against local help; debugger versions can differ.

## 1. Lab access and debugger setup

| Command / term | Short overview |
|---|---|
| `xfreerdp` (Kali or Parrot terminal) | Opens an authorized Windows Remote Desktop session. |
| `$PID` (PowerShell) | Displays the process ID of the current PowerShell session. |
| `.hh` | Opens WinDbg help. |
| `.cls` | Clears the debugger command output. |
| `.sympath` | Displays or configures symbol lookup paths. |
| `.symfix` | Sets up a Microsoft symbol-server path. |
| `.reload` | Refreshes symbol information. |
| `!dh -h` | Displays help for the local image-header extension. |

## 2. Programs, modules and symbols

| Command / term | Short overview |
|---|---|
| `lm` | Lists modules loaded into the current debugging session. |
| `lm m notepad` | Filters the loaded-module list to a benign Notepad example. |
| `lmvm notepad` | Displays detailed module information, including image size. |
| `lmD` | Lists modules with clickable debugger links where supported. |
| `!dh -f` | Displays image file headers for a selected module. |
| `!dh -s` | Displays the image section headers. |
| `!dh -i` | Lists imports when supported by the installed WinDbg extension. |
| `!dh -e` | Lists exports when supported by the installed WinDbg extension. |
| `!dh -a` | Displays available image-header information. |
| `x` | Searches the debugger's symbol names using a module or pattern. |
| `dt` | Displays a named data type or structure. |
| `u` | Displays machine instructions in a human-readable form. |
| `u @rip L1` | Displays the current instruction on x64. |

## 3. Memory inspection

| Command / term | Short overview |
|---|---|
| `db` | Displays memory in individual bytes. |
| `dw` | Displays memory in two-byte values. |
| `dd` | Displays memory in four-byte values. |
| `dq` | Displays memory in eight-byte values. |
| `dp` | Displays memory using the target's pointer size. |
| `da` | Displays single-byte character text from an authorized memory location. |
| `du` | Displays Unicode text from an authorized memory location. |
| `dps` | Displays pointer values with corresponding symbol names when available. |
| `s -a` | Searches an authorized memory range for single-byte text. |
| `s -u` | Searches an authorized memory range for Unicode text. |
| `s -b` | Searches an authorized memory range for byte patterns. |
| `!heap` | Displays information about the program's heap memory. |
| `!address` | Displays memory-region information. |
| `!address ADDRESS` | Displays information about a selected memory address. |
| `!address -summary` | Summarizes memory-region categories. |
| `!address -f:PAGE_EXECUTE_READWRITE` | Lists memory regions with read, write and execute permissions. |
| `!address -f:PAGE_EXECUTE_READ` | Lists memory regions with read and execute permissions. |
| `L8` (range modifier) | Requests eight items in a display command, not necessarily eight bytes. |

## 4. Threads, call stacks and registers

| Command / term | Short overview |
|---|---|
| `~` | Lists threads in the selected process. |
| `~1s` | Selects debugger thread number 1, if available. |
| `k` | Displays the selected thread's call stack. |
| `k 2` | Limits the call stack to two entries. |
| `~*k` | Displays call stacks for all threads. |
| `r` | Displays the current register values. |
| `r rip` | Displays the current instruction address on x64. |
| `r r8` | Displays the current value of the R8 register. |
| `r dr1` | Displays the DR1 debug register on compatible processors. |
| `rX` (training shorthand) | Refers to vector-register inspection in the training notes. Check local help; documented syntax for one register is `r xmm0`. |
| `? @$teb` | Displays the address of the current thread environment block. |
| `? @$ra` | Displays the debugger's return-address value. |
| `? poi(@rsp)` | Reads a pointer-sized value from the current stack location. |
| `dx (void**)@rsp` | Displays the current stack pointer as a pointer-to-pointer value. |
| `dx @rdx,d` | Displays the RDX register value in decimal. |
| `!gle` | Displays the Windows last-error value for the current thread. |
| `?` | Evaluates an expression, such as a basic arithmetic calculation. |
| `??` | Evaluates a C++-style expression. |

## 5. Breakpoints and navigation

| Command / term | Short overview |
|---|---|
| `bp` | Sets a breakpoint at a specified location. |
| `bu` | Sets a symbolic breakpoint that can resolve when a module loads. |
| `bl` | Lists configured breakpoints; a listed breakpoint is not proof of a hit. |
| `bc 1` | Clears breakpoint number 1. |
| `bc *` | Clears all breakpoints. |
| `p` | Steps over a call or to the next instruction. |
| `t` | Steps into a call or to the next instruction. |
| `gu` | Runs until the current function returns. |
| `pt` | Runs until a return instruction is reached. |
| `g` | Continues a paused benign program or advances a recording. |
| `.restart` | Restarts a program launched under the debugger. |
| `p-` | Steps backward over a call in a TTD recording. |
| `t-` | Steps backward into a call in a TTD recording. |
| `g-` | Moves backward until a stopping event in a TTD recording. |
| `!tt POSITION` | Moves to a selected position within a TTD recording. |

## 6. Debugger data model (dx)

| Command / term | Short overview |
|---|---|
| `dx` | Displays the debugger's browsable data model. |
| `dx -r1`, `dx -r2`, `dx -r3` | Controls how deeply a data model object is expanded. |
| `dx -g` | Shows supported results in a grid format. |
| `dx @$curprocess` | Displays information about the current process. |
| `dx @$curprocess.Name` | Displays the current process name. |
| `dx -r1 @$curprocess.Attributes.CurrentDirectory` | Displays the process's current working folder when available. |
| `dx -r1 Debugger.Settings` | Displays debugger settings. |
| `dx -r1 Debugger.LastEvent` | Displays the most recent debugger event. |
| `dx -r2 Debugger.Utility.Control` | Displays debugger control objects. |
| `dx -r3 Debugger.Sessions[0x0].OS,d` | Displays OS details for the first debugger session. |
| `dx -r1 Debugger.State.PseudoRegisters.General` | Lists debugger-managed shortcut values. |
| `dx Debugger.State.DebuggerVariables.vars` | Displays saved debugger variables. |
| `dx -r2 @$curthread.Stack` | Displays the current thread's call stack. |
| `dx @$curprocess.Threads` | Lists threads in the current process. |
| `dx @$curprocess.Threads.Count(),d` | Counts threads in decimal. |
| `dx -r2 @$curprocess.Modules[0x0]` | Displays the first entry in the module list. |
| `dx @$curprocess.Modules.Last()` | Displays the final listed module. |
| `dx @$curprocess.Modules.Last().Contents.Exports` | Displays exports of the final listed module when available. |
| `dx -r1 @$curprocess.Attributes.Environment.Variables` | Displays process environment settings; keep sensitive values private. |
| `dx -r2 @$curthread.Stack.Frames[0x0].Attributes` | Displays details for the top stack frame. |
| `dx -r1 @$curprocess.Memory.ManagedHeap.ObjectsByType` | Groups available managed .NET heap information by object type. |
| `dx @$a=5, @$b=9, @$a+@$b` | Stores two harmless example values and displays the sum. |
| `,d` (format modifier) | Displays appropriate numeric results in decimal. |

## 7. LINQ filtering and organization

| Command / term | Short overview |
|---|---|
| `Where()` | Keeps records matching a condition. |
| `Contains()` | Checks whether compatible data contains a specified value. |
| `Select()` | Chooses or transforms fields for display. |
| `Count()` | Counts records in the result. |
| `First()` | Returns the first matching record. |
| `Last()` | Returns the final matching record. |
| `Distinct()` | Removes duplicate values. |
| `GroupBy()` | Groups records by a shared value. |
| `OrderBy()` | Sorts records in ascending order. |
| `OrderByDescending()` | Sorts records in descending order. |

## 8. Time Travel Debugging data model

| Command / term | Short overview |
|---|---|
| `dx @$cursession.TTD` | Displays available recorded-session analysis objects. |
| `TTD.Memory()` | Provides recorded memory-access information for an authorized recording. |
| `TTD.Calls()` | Provides recorded function-call information. |
| `TTD.Data.Heap()` | Provides recorded heap events, including allocations. |
| `TimeStart` | Identifies the recording position associated with an event. |
| `IP` | Identifies an instruction location in a recorded memory event, not a network address. |
| `ReturnValue` | Represents a function's recorded return value. |
| `Action`, `Size`, `Address` | Describe the recorded heap event type, size and location. |

## 9. JavaScript debugger scripting

| Command / term | Short overview |
|---|---|
| `.scriptload` | Loads a reviewed script into the debugger and runs its initialization when provided. |
| `.scriptrun` | Loads and runs a reviewed debugger script. |
| `.scriptunload` | Unloads a script and performs supported cleanup. |
| `.scriptlist` | Lists scripts currently loaded in the debugger. |

## 10. Ghidra: Windows API reference (not debugger commands)

| Command / term | Short overview |
|---|---|
| `CreateRemoteThread` | Creates a thread in another process; review unexpected cross-process behavior. |
| `SetThreadContext` | Changes saved processor information for a thread; assess the surrounding evidence. |
| `ResumeThread` | Allows a suspended thread to continue, subject to its suspend count. |
| `CreateProcessA` | Starts a new program using the single-byte Windows API variant. |
| `RpcStringBindingComposeA` | Prepares RPC connection information; does not establish a connection itself. |
| `connect` | Requests a connection using a networking socket. |

## General examples – known harmless software

Use the **WinDbg Command** window in an authorized benign debugging session.

| Example | Short overview |
|---|---|
| `lm m notepad` | Lists the matching loaded module. |
| `x notepad!*` | Lists matching symbols when available. |
| `!dh -f notepad` | Displays file headers for the selected module. |
| `db ADDRESS L8` | Displays eight bytes from a known harmless memory location. |
| `? 0x10 + 0x20` | Demonstrates hexadecimal arithmetic using fictional values. |
| `dx @$curprocess.Modules.Select(m=>m.Name)` | Displays module names without other fields. |
| `dx @$curprocess.Modules.Count(),d` | Counts loaded modules in decimal. |

**Note:** Replace a placeholder with an address from the current benign session only. Use a recorded trace for replay. Never assume a missing result or an incomplete recording proves that an event did not occur.

## Selected commands practiced during the module

The following command patterns come from my training notes, with lab-specific values replaced by neutral examples. Use a known harmless program for live inspection or an authorized recorded session for TTD. Section numbers come from the recorded training notes; supplemental examples without an explicit lesson number are labeled separately.

| Command | Module section(s) | Topic | Short overview |
|---|---|---|---|
| `lm m notepad` | 2, 3 | Modules and image identification | Confirms the selected program is loaded and shows its memory range. |
| `lmvm notepad` | 2 | Detailed module information | Displays detailed module and image-size information. |
| `!dh -h` | 2 | Image-header help | Checks which image-header options the installed debugger supports. |
| `!dh -i MODULE_ADDRESS` | 2 | Imported functions | Lists imported functions, when supported. |
| `!dh -e MODULE_ADDRESS` | 2 | Exported functions | Lists exported functions, when supported. |
| `x MODULE!PATTERN` | 2; supplemental reference | Symbol and function searches | Searches symbols using a selected module and name pattern. |
| `dx -r1 Debugger.LastEvent` | 5 | Debugger data model | Reviews the most recent recorded debugger event. |
| `dx @$curprocess.Name` | 5 | Current process | Confirms the selected process name. |
| `dx -r1 @$curprocess.Attributes.CurrentDirectory` | 5 | Process attributes | Displays the current working folder. |
| `dx @$curprocess.Threads.Count(),d` | Supplemental reference (related to 5) | Thread count | Counts threads and displays the result in decimal. |
| `dx -r2 @$curthread.Stack` | 5 | Thread stack | Displays the selected thread's call trail. |
| `dx @$curprocess.Modules.Last().Contents.Exports` | Supplemental reference (related to 5–6) | Module exports | Displays the exports of the final listed module, if available. |
| `dx @$cursession.TTD` | 7 | Time Travel Debugging | Opens analysis objects for an existing Time Travel Debugging recording. |
| `!tt POSITION` | 7, 8 | Recorded-session navigation | Moves to a selected position in an authorized recording. |
| `.scriptload SCRIPT_PATH` | 12 | JavaScript debugger scripting | Loads a reviewed debugger script from an approved location. |

**Why it matters:** The command examples demonstrate how to validate a module, review its structure, organize session information and interpret recorded evidence. Verify current-session addresses and supported options before drawing conclusions.

## Why it matters

Commands help an analyst gather and organize technical evidence, understand recorded behavior and document investigation findings. A function import, a loaded module, a symbol name, a breakpoint and an observed call represent different evidence. No single indicator establishes malicious activity by itself.

## References

- [Microsoft Learn: WinDbg user-mode guide](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/getting-started-with-windbg)
- [Debugger memory display](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/d--da--db--dc--dd--dd--df--dp--dq--du--dw--dw--dyb--dyd--display-memor)
- [Registers](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/r--registers-)
- [TTD navigation](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-navigation-commands)
- [TTD data model](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-object-model)
- [JavaScript debugger scripting](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/javascript-debugger-scripting)
