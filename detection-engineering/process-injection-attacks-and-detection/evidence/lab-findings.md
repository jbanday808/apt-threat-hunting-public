# Sanitized lab findings

**Training context:** Authorized HTB Academy virtual lab. Dates reflect the January 1, 2027 HST study session. This is not a production incident or a real threat-actor attribution.

## 1. Debugger observations

The x64dbg breakpoint list displayed three API breakpoints as enabled: VirtualAlloc, WriteProcessMemory and CreateRemoteThread. All three reported **zero hits** in the captured session. The call-stack screenshot showed Windows system function calls in a Notepad process. These images establish configuration and observation context only, not successful execution of the APIs.

## 2. DLL static analysis

Ghidra was used to review the reflective DLL's memory map, a symbol named ReflectiveLoader, and the decompiled sample. The supplied decompiler text contains a hardcoded API-related hexadecimal constant (documented privately as an analysis observation). Ghidra did not explicitly label the API; the association was inferred from the observed function's role. A hardcoded API identifier is not a cryptographic file hash.

## 3. Get-InjectedThread detection

The user's captured detection output reported an existing Notepad thread with:

| Field | Observed value |
|---|---|
| Process name | notepad.exe |
| Thread memory protection | PAGE_EXECUTE_READWRITE |
| Allocation protection | PAGE_EXECUTE_READWRITE |
| Memory state | MEM_COMMIT |
| Memory type | MEM_PRIVATE |
| Region size | Recorded in the original lab output; exact exercise response retained privately. |
| Path mismatch | False |

**Assessment:** A committed private executable region associated with the thread is a suspicious observation. The result strengthens the lab detection hypothesis, but does not independently establish a production compromise. Confirm with existing process, memory and event evidence. The tool's command line, account SID, host identifiers, memory bytes, and addresses are intentionally omitted here.

## 4. Screenshot inventory

These are filenames confirmed from the study conversation; the actual images remain in the user's local evidence folder unless separately approved and reviewed for inclusion.

| Screenshot | Caption |
|---|---|
| 18_x64dbg_Breakpoints.png | Enabled API breakpoints and zero hits in the captured session. |
| 19_x64dbg_Call-Stack.png | Current Notepad threads and system call stack. |
| 20_Ghidra_DLL-Memory-Map.png | PE memory map showing code and data section permissions. |
| 21_Ghidra_LoadLibraryA-Hash.png | Red-annotated static evidence of the observed hardcoded hexadecimal constant. |
| 22_Get-InjectedThread_Detection.png | Suggested filename for the captured detection output; screenshot file not independently verified. |

For future evidence, save originals separately and label any annotations. Review screenshots for credentials, active lab IP addresses, personal identifiers, flags, proprietary course content and live memory data before publishing. Never include runnable payloads or raw memory dumps in a portfolio repository.
