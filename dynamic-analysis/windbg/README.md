# Introduction to Dynamic Analysis with WinDbg

[Back to Dynamic Analysis](../README.md) · [Command reference](commands.md) · [Offline setup and TTD practice](offline-practice.md) · [34 annotated screenshots](screenshots/README.md)

**HTB Academy:** In progress | **Local WinDbg practice:** Completed December 29, 2026 HST

**What is dynamic analysis?** Examining how a program behaves while running or by reviewing a recorded session. WinDbg helps identify loaded libraries, program activity and memory information.

## Step 1 – Prepare and verify the evidence

- Use an authorized, isolated Windows VM with security protection enabled.
- Preserve the original file and record its SHA-256 fingerprint.
- Use Ghidra for static inspection without execution. In WinDbg, select **File → Open trace file** for a saved TTD recording or **Open dump file** for an existing memory dump.
- For live practice, use a known harmless program, paused in WinDbg.

| PowerShell command | Overview |
|---|---|
| `Get-FileHash -LiteralPath 'C:\Evidence\sample.exe' -Algorithm SHA256` | Records a unique file fingerprint. |
| `Get-AuthenticodeSignature -FilePath 'C:\Evidence\sample.exe'` | Checks the file's digital signature. |

Replace the example file path with the verified evidence path. An unsigned file alone is not proof of malware.

## Step 2 – Identify the executable and loaded libraries

Run debugger commands in **View → Command**, not PowerShell. Wait for the debugger prompt.

| WinDbg command | Overview |
|---|---|
| `lm` | Lists the program and loaded libraries. |
| `lmvm MODULE_NAME` | Displays module location, version and image size. |
| `!dh -f MODULE_BASE` | Displays the executable's header information. |
| `!dh -s MODULE_BASE` | Lists executable sections containing instructions, data and resources. |

Replace `MODULE_NAME` and `MODULE_BASE` with the module name and starting address from the current `lm` results.

**What to look for:** Unexpected modules, unfamiliar file locations and unusual file metadata. An imported function or loaded library is a clue, not proof of malicious activity.

## Step 3 – Review threads and program activity

| WinDbg command | Overview |
|---|---|
| `~` | Lists active threads (units of work). |
| `k` | Shows the current thread's call stack (trail of active function calls). |
| `dx @$curprocess.Name` | Confirms the selected process. |
| `!address -summary` | Summarizes available memory regions. |

**What to look for:** Unexpected program activity and differences from a known normal baseline. A missing symbol may limit interpretation.

## Step 4 – Review recorded activity with TTD

**Time Travel Debugging (TTD)** replays a saved execution history without relaunching the original program.

| WinDbg command | Overview |
|---|---|
| `dx @$cursession.TTD` | Displays available recording-analysis objects. |
| `dx -g @$curprocess.TTD.Events` | Displays recorded events in a table. |
| `dx -g @$curprocess.TTD.Threads` | Displays recorded threads and activity ranges. |

**What to look for:** Module loading and unloading, thread creation and termination, and the sequence of recorded activity. A trace position marks a place in the recording, not a clock time.

## Step 5 – Validate and document findings

- Correlate observations with relevant Sysmon, Defender or network logs.
- Record the evidence source, file fingerprint, relevant events, findings and limitations.
- Preserve sanitized screenshots. Report confirmed facts separately from suspected activity; avoid declaring compromise without supporting evidence.

**Practice result:** Verified WinDbg installation, examined a harmless Windows executable and reviewed a saved TTD recording containing 22 displayed events and two recorded threads.

## Why it matters

WinDbg helps analysts understand program behavior, validate security alerts and provide evidence-based incident response recommendations.

## References

- [Microsoft WinDbg documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/)
- [Microsoft TTD overview](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/time-travel-debugging-overview)
