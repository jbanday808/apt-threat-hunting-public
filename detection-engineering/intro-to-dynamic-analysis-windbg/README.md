# Introduction to Dynamic Analysis with WinDbg

[Detection engineering home](../README.md) · [Repository home](../../README.md)

**Training provider:** Hack The Box (HTB) Academy  
**Module:** Introduction to Dynamic Analysis with WinDbg  
**Status:** Completed ✅ (30/30 exercises)  
**Completion reported:** December 30, 2026 (Hawaiʻi time)  
**Academy reward:** +200 points, as shown on the module completion screen

[HTB Academy completion achievement](https://academy.hackthebox.com/achievement/865385/300) · [Completion screenshot](screenshots/01_windbg_module_completion.png)

![HTB Academy WinDbg module completion: 30 of 30 exercises, completed December 30, 2026](screenshots/01_windbg_module_completion.png)

## 1. Overview

I completed the Intro to Dynamic Analysis with WinDbg module in an authorized training environment. The module taught me how to inspect Windows program behavior, examine memory, review recorded activity, and identify evidence useful for cybersecurity investigations.

Dynamic analysis means observing how a program behaves. Instead of relying only on the file's appearance, an analyst examines its activity, such as the Windows functions it calls, the memory it uses, and changes it makes while running.

This is a public, defensive learning guide, not an HTB answer key. It summarizes the techniques I learned and uses safe examples. Lab credentials, assessment answers, flags, raw traces, precise lab addresses, and recovered command text are intentionally excluded. I used only the isolated HTB lab and supplied recordings; the results are not production detections.

## 2. Tools and environment

| Tool | Purpose |
|---|---|
| Kali Linux / HTB Pwnbox | Connect to the authorized training environment. |
| FreeRDP | Access the Windows lab remotely. |
| WinDbg | Examine Windows program activity and memory. |
| Time Travel Debugging (TTD) | Replay recorded program activity forwards and backwards. |
| WinDbg data model and LINQ | Filter and organize evidence. |
| JavaScript debugger scripting | Understand how repeated analysis tasks can be organized. |
| Windows symbols | Associate addresses with recognizable function names. |

## 3. Connect to the lab

1. Start the assigned HTB Windows lab.
2. Connect to the Academy VPN if using a local Kali VM.
3. Open a terminal on Kali and connect using the current lab connection details.

```bash
xfreerdp /v:<LAB_IP> /u:<LAB_USER> /dynamic-resolution
```

**Explanation:** Opens the remote Windows desktop. Replace the placeholders; entering the authorized lab password at the prompt is recommended.

Optional syntax for the isolated HTB lab, when specifically required:

```bash
xfreerdp /v:'<LAB_IP>' /u:'<LAB_USER>' /p:'<LAB_PASSWORD>' /cert:ignore /dynamic-resolution
```

- `/p:` supplies the lab password. Prefer the password prompt because command-line secrets can appear in shell history or process information.
- `/cert:ignore` skips server certificate verification. Use only for the known, isolated training target when necessary; never as a default for production connections.

Do not publish actual lab connection details or credentials. See [FreeRDP command-line options](https://github.com/FreeRDP/FreeRDP/blob/master/client/common/cmdline.h).

4. Open WinDbg on the Windows lab.
5. Select **View > Command** if the command window is hidden.

Enter only the commands, not the debugger prompt. For any unfamiliar program, prefer a supplied recording or a benign practice application instead of launching it.

## 4. Learn the debugger basics

Practice these read-only inspection commands against an authorized benign program or supplied trace.

| Command | Simple explanation |
|---|---|
| `lm` | Lists the files and libraries loaded by the program. |
| `~` | Lists the program's threads, or individual streams of work. |
| `k` | Shows the sequence of function calls leading to the current point. |
| `r` | Displays processor registers, which hold temporary information. |
| `!address -summary` | Summarizes memory regions. |
| `bl` | Lists configured breakpoints, or inspection pauses. |
| `dx @$curprocess.Name` | Identifies the currently selected program. |

A breakpoint pauses execution at a chosen location, so an analyst can inspect program state. A listed breakpoint is not proof that execution reached it.

## 5. Section 3: Understand function calls and network intent

The lesson introduced imported Windows functions and how they help explain a program's possible behavior.

1. Identify the program and its loaded libraries.
2. Review the relevant Windows function name.
3. Examine the evidence at the recorded call and distinguish a requested destination from observed traffic.
4. Document the observation without treating a requested connection as a successful one.

**What I learned:** A program can request a network address through Windows functions. Function and parameter evidence may help establish intent, but success must be verified separately.

**Example inspection command:**

```text
lm
```

It shows loaded libraries. Use this as supporting context, not as evidence that every function in a library has executed.

## 6. Section 4: Understand network destinations

The lab introduced how network destination information can be represented in program memory.

1. Review the supplied network-related evidence.
2. Distinguish the destination address (where the program intends to connect) from the port (which service it intends to reach).
3. Check the recorded result and available network telemetry before making a claim.

**What I learned:** An address, port, and connection result describe different parts of network activity. They should not be confused with a verified command-and-control connection.

## 7. Section 5: Explore debugger information

WinDbg offers a structured data model that organizes details about the current program.

```text
dx @$curprocess
```

**Explanation:** Displays the selected program's information.

```text
dx @$curprocess.Name
```

**Explanation:** Verifies which program is being examined.

```text
dx @$curprocess.Threads.Count(),d
```

**Explanation:** Counts the program's threads and displays the count as a decimal number.

```text
dx -r1 Debugger.LastEvent
```

**Explanation:** Displays the most recent debugger event.

**What I learned:** Confirming the selected process and its environment prevents drawing conclusions from the wrong application.

## 8. Section 6: Filter evidence with LINQ

LINQ provides a simple way to narrow a large list of information.

| Operation | Purpose |
|---|---|
| Where | Keeps records that match a condition. |
| Select | Chooses the fields to display. |
| Count | Totals the matching records. |
| GroupBy | Groups similar records together. |
| OrderBy | Sorts records into a useful order. |

Safe practice example, using the current benign process:

```text
dx @$curprocess.Modules.Count(),d
```

**Explanation:** Counts loaded libraries without changing the process.

```text
dx @$curprocess.Modules.Select(m=>m.Name)
```

**Explanation:** Displays library names rather than every property.

**What I learned:** Filtering reduces the amount of data an analyst must manually review. Confirm whether a question requires all events, unique names, or successful events only.

## 9. Section 7: Replay a recorded program with Time Travel Debugging

TTD is like replaying a recording of a program's behavior. It can move through the original recorded execution without launching the original program again.

1. In WinDbg, select **File > Start debugging > Open trace file**.
2. Open the authorized `.run` recording, not its companion `.idx` index.
3. Wait for the trace to finish loading.
4. Confirm the session contains TTD information:

```text
dx @$cursession.TTD
```

**Explanation:** Displays the recorded events and tools that can be queried.

5. For a benign practice trace, use these replay controls:

| Command | Explanation |
|---|---|
| `p` / `p-` | Step forward or backward over a call. |
| `t` / `t-` | Step forward or backward into a call. |
| `g` / `g-` | Continue the recorded timeline forward or backward. |
| `!tt 50` | Move to the middle of the recorded timeline. |

These navigation commands apply to an open TTD recording. In live debugging, some controls instead advance the actual running program.

6. Count benign dialog calls in a compatible sample recording:

```text
dx @$cursession.TTD.Calls("user32!MessageBoxW").Count(),d
```

**Explanation:** Counts recorded calls to a Windows message-box function. This is an illustrative practice query, not an HTB answer.

**What I learned:** The recorded timeline lets analysts revisit specific moments and corroborate what happened rather than repeatedly executing a sample.

## 10. Section 8: Understand suspicious memory activity

The exercise introduced memory allocation, recorded memory writes, and the difference between file-backed and private memory. I learned that recognizable file-header information and embedded names can support a lead when interpreted within the surrounding evidence.

1. Review the memory allocation evidence in the supplied recording.
2. Compare the region's characteristics with expected application behavior.
3. Review the recorded findings, identifying relevant changes and supporting context.
4. Document what the evidence does and does not prove.

```text
!address -summary
```

**Explanation:** Provides an overview of memory regions.

An unusual memory region or executable permissions alone do not prove injection. Analysts should correlate multiple independent observations. An embedded filename is a clue, not necessarily a verified identity.

## 11. Sections 12–13: Introduction to debugger scripting

I learned how WinDbg's data model and JavaScript scripting can organize repeated inspection tasks and add context to program analysis.

1. Confirm the selected debugger session and tool scope.
2. Review the supplied lesson scripts and their intended purpose.
3. Understand the difference between displaying recorded information and changing program execution.
4. Review recorded function-call evidence and verify it against the debugger's ordinary views.

```text
.scriptlist
```

**Explanation:** Lists debugger scripts currently loaded in the session.

**What I learned:** Automation can speed up repetitive defensive analysis. Scripts and their results still require human review, and unknown scripts should not be executed on production systems.

## 12. Section 15: Skills assessment

I completed the final assessment, using recorded program behavior and corroborating evidence rather than treating one debugger view as conclusive.

| Scenario | What I investigated | Lesson |
|---|---|---|
| Changed command-line information | Compared early and later process information from the supplied recording. | A displayed command line can change; compare evidence over time. |
| Registry activity | Reviewed recorded Windows Registry operations and their associated context. | Distinguish the registry key from the named value and observed setting change. |
| Suspicious copied code | Reviewed memory-region information and the relationship between the recorded activity and its caller. | An unusual memory location is a supporting clue, not proof of malware. |
| Network and program-launch activity | Compared recorded network and launch evidence. | A network message can be partial; correlate independent evidence before drawing conclusions. |

The assessment was completed in HTB, with the platform reporting module completion and +200 points. Q1–Q3 procedural notes included templates, rather than full captured transcripts; the Q4 completion was documented in the supplied lab notes. I have not published the assessment flags or recovered command text.

## 13. Troubleshooting guide

| Issue | What to check |
|---|---|
| Remote desktop does not connect | Verify the Academy VPN, lab timer, and current target address. |
| Command pane is missing | Open **View > Command**. |
| Trace will not open | Extract the supplied archive and open the matching `.run` file. |
| Trace is slow or indexing | Wait for indexing to finish and check available disk space. |
| TTD object is missing | Confirm a TTD recording is open rather than a live process or ordinary dump. |
| Function names are missing | Check the existing symbol configuration and use trusted Microsoft symbol sources. |
| Breakpoint is listed but not hit | A listed breakpoint is only configured; check the actual debugger stop. |
| Memory cannot be read | Verify the recording, selected thread, and recorded time. |
| No results | Confirm the query scope and whether the selected data exists in that recording. |
| One recorded message is incomplete | Compare supporting evidence instead of guessing missing content. |

Useful read-only checks:

```text
.sympath
bl
dx @$curprocess.Name
dx @$cursession.TTD
```

**Explanation:** Check symbol settings, configured pauses, the selected application, and the recorded session. The last command is intended for TTD sessions.

See Microsoft's TTD troubleshooting reference before rebuilding an index. Keep the original recording intact.

## 14. Apply the lessons to detection engineering

| Investigation clue | Defensive use |
|---|---|
| Unexpected process or library | Compare against expected software behavior. |
| Network destination | Correlate with firewall, proxy, DNS, or endpoint records. |
| Registry change | Investigate unauthorized changes to system settings. |
| Memory anomaly | Corroborate with endpoint security and memory analysis. |
| Changed process information | Compare records from multiple times or sources. |
| Recorded application launch | Review process lineage and the surrounding activity. |

**Recommended analyst workflow:** Identify a clue → verify the source and timeline → correlate supporting telemetry → document confidence and limitations → review the hypothesis.

## 15. Evidence handling and completion

- Preserve original records in the authorized lab or evidence location.
- Capture only the minimum screenshots required to explain the investigation.
- Remove credentials, flags, lab connection details, private trace data, and recovered sensitive commands from public copies.
- Label illustrative queries separately from observed results.
- Record the date and completion status without claiming production deployment or verified real-world compromise.

Suggested documentation naming convention:

| File name | Suggested evidence |
|---|---|
| `01_windbg_module_completion.png` | Sanitized completion screen. |
| `02_windbg_process_overview.png` | Benign process inspection. |
| `03_windbg_ttd_session.png` | Sanitized recorded timeline. |
| `04_windbg_evidence_correlation.png` | Redacted investigation result. |

The module completion screenshot is included as public achievement evidence. The other filenames are suggested; no raw analysis screenshots or traces are included in this public directory.

## 16. Key takeaways

- Dynamic analysis helps explain program behavior.
- WinDbg exposes process, thread, memory, and function-call information.
- TTD enables repeatable examination of recorded activity.
- LINQ and scripts help organize large volumes of data.
- Combining evidence improves confidence and reduces false conclusions.
- HTB lab completion demonstrates training experience, not production deployment.

## References

- [HTB Academy](https://academy.hackthebox.com/)
- [Microsoft Learn: WinDbg overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/windbg-overview)
- [Microsoft Learn: Time Travel Debugging overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-overview)
- [Microsoft Learn: Working with trace files](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-trace-file-information)
- [Microsoft Learn: Introduction to TTD objects](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-object-model)
- [Microsoft Learn: TTD Calls objects](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-calls-objects)
- [Microsoft Learn: TTD troubleshooting](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-troubleshooting)
