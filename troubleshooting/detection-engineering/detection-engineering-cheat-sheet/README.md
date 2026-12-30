# Detection engineering cheat sheet – Troubleshooting

The following tables consolidate the documented setup, telemetry and scoring issues from this study reference. Work through them in order for the affected tool; confirm the result before continuing.

## 1. Command line, Python and Frida

| Error / issue | Cause or check | Fix |
|---|---|---|
| `Start-Process` not recognized | Command Prompt instead of PowerShell. | Run `powershell` first. See [Start a test process](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#step-1--start-your-test-process). |
| Empty PowerShell file path | The path variable was not initialized or does not refer to an existing file. | Set the variable, then use `Test-Path -LiteralPath $dll`. See [Check a PowerShell file path](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#check-a-powershell-file-path). |
| `dumpbin` not recognized | The tool is not available in a standard terminal. | Use the Visual Studio Developer Command Prompt or the read-only PowerShell alternative. See [Check library function names](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#check-library-function-names). |
| Python package unavailable | Wrong environment or missing package. | Activate the correct environment and verify the package with `python -m pip show PACKAGE`. See [Kali Python commands](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#1-kali-linux--command-essentials). |
| `conda` not recognized | A normal terminal may not have Conda initialized. | Open Anaconda Prompt from Start and run `conda --version`. See [Anaconda environment commands](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#check-the-existing-environment). |
| `frida` not recognized | Frida may be installed in another environment. | Activate the correct environment, run `python -m pip show frida-tools` and check `frida --version`. See [Verify Frida](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#check-the-existing-environment). |
| No Frida output | Check the selected benign process, script path and whether the expected activity occurred. | Verify the process identifier; generate the harmless activity again. See [Attach to the test process](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#step-3--attach-to-the-test-process). |

## 2. Windows telemetry and ATT&CK Navigator

| Error / issue | Cause or check | Fix |
|---|---|---|
| No event log results | Collection, retention, permissions or time range may be limiting the result. | Check the log channel and event count before widening the time range. See [Check event log availability](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#check-event-log-availability). |
| Splunk shows events outside the incident period | Search time range is set to All time. | Specify the incident start and end dates before reviewing results. |
| Original filename field is blank | The executable may not have original filename metadata, or the field may not be extracted. | Record the observed file name and path; note the missing metadata. |
| Too many registry events in Splunk | Broad time range includes routine Windows changes. | Narrow the investigation time range and review grouped records. |
| Historical event not found in the local Windows log | The event may have been archived, collected elsewhere or aged out. | Review the authorized historical Splunk evidence; do not assume the activity never occurred. |
| Event displays an unexpected error message within a recorded value | Event formatting may substitute a message for a literal token. | Compare the original structured evidence with a known-good configuration rather than guessing. |
| Process Monitor has no matching results | Filter, capture timing or activity categories may not match the event. | Review filters, enable the relevant activity category and repeat a benign test. See [Process Monitor](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#step-3--observe-benign-activity-with-process-monitor). |
| Navigator Create button disabled | Check layer variables, Enterprise version and the layer limit. | Use matching Enterprise versions, the displayed layer variables and no more than ten layers. See [Navigator troubleshooting](../../../threat-hunt/proactive-threat-hunt-correlation/guides/manual-correlation.md#troubleshooting). |

## 3. Ghidra Windows debugger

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

## 4. Summiting the Pyramid – Scoring mistakes corrected

| Error / issue | Fix / lesson |
|---|---|
| Confused an application-level observation with a user-mode API observation. | Identify the actual origin of the recorded evidence before choosing the host-model letter. |
| Assigned too much robustness to exact HTTP request metadata. | Treat specific literal values as exact indicators rather than established behavior, and use supporting evidence. |
| Treated the DNS query name as a fixed protocol header field. | Distinguish the DNS question section from its fixed header when selecting the network-model category. |

**What I learned:** Check the evidence first. Record the error, fix and test result; distinguish scoring mistakes from tool failures.

## 5. Static analysis and memory evidence

| Error / issue | Cause or check | Fix |
|---|---|---|
| File name differs in capitalization | Linux file names are case-sensitive. | Use the exact name shown by `ls -lh`. |
| Ghidra cannot find a Program Database (PDB) symbol file | Optional debugging symbols are unavailable. | Continue static analysis; some functions have generated names. |
| Splunk has no memory protection results | The available event types may not record that field. | Review the event-type summary and document the visibility gap. |
| Scalar search returns too many matches | The same number can appear in unrelated code. | Verify meaning from context rather than a number alone. |
| System Informer shows modules instead of permissions | The Modules tab lists loaded libraries. | Use the Memory tab on an approved benign process to learn permission labels. A snapshot is not a history of changes. |
| System Informer shows an exited process | The displayed memory view may be stale. | Label the snapshot as historical; do not treat it as proof of ongoing activity. |
| IDA requests debugging symbols | The optional symbol file is not available in the offline lab. | Skip the lookup and continue static inspection. |
| IDA opens the Edit function dialog | The selected action edits function properties. | Cancel the dialog; do not modify the sample. |
| Answer formatting is rejected | A label and number were combined. | Use the requested format and retain the supporting evidence separately. |

## 6. DLL loading and thread activity

| Error / issue | Cause or check | Fix |
|---|---|---|
| `ghidra` is not recognized in Windows PowerShell | The launcher is a batch file rather than a command on PATH. | Locate the installed `ghidraRun.bat` and open it using its verified full path; see Section 3. |
| Exports only show an entry point; functions appear as `FUN_...` | Original symbol names may not be available. | Treat generated labels as identifiers, not evidence of a routine's original name. |
| A familiar imported API is mistaken for the main suspicious behavior | Static imports indicate referenced capabilities, not necessarily what happened. | Compare static observations with independent evidence; distinguish thread creation from changes to thread state. |
| A recorded DLL is confused with the program that loaded it | Sysmon's `Image` and `ImageLoaded` fields describe different objects. | Read both fields and correlate with the process record. |
| A memory permission is inferred from process access alone | The event does not directly describe memory permissions. | Check available telemetry and document the gap if there is no supporting record. |

**Study reference:** [Suspicious DLL loading and thread activity](../../../detection-engineering/detection-engineering-cheat-sheet/README.md#15-suspicious-dll-loading-and-thread-activity--correlate-static-and-recorded-evidence).

[Back to the detection engineering cheat sheet](../../../detection-engineering/detection-engineering-cheat-sheet/README.md) · [All troubleshooting guides](../../README.md)
