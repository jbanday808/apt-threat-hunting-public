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

## 4. Final skills assessment — sanitized results

The module completion screen confirmed all sections completed on January 1, 2027 HST.

| Evidence source | Recorded observation | Limitation |
|---|---|---|
| Sysmon 1 | 20 process-creation records in the scoped process export | Repeated executions can generate repeated records. |
| Sysmon 8 | 12 remote-thread creation records | Does not independently classify every technique. |
| Sysmon 10 | 86 process-access records | Access alone is not proof of code injection. |
| Sysmon 25 | No process-tampering records in the scoped export | Does not rule out unobserved tampering. |
| Sysmon 22 | Candidate DNS queries correlated with requesting processes | A query alone does not establish successful execution, connection, or origin in a particular function. |
| Sysmon 11 | 301 file-creation records reviewed | Findings included relevant artifacts and ordinary background system activity. |
| Filesystem inspection | Hidden attributes, ordinary stream metadata and encoded non-executable data observed | Names, encoded fragments, and exercise responses are retained privately. |

The scoped process-event export contained 118 records. The data supported a defensive correlation exercise and demonstrated the importance of separating observed behavior from inferred classification. See the [assessment workflow](../docs/skills-assessment-defensive-workflow.md) and [troubleshooting notes](../troubleshooting/errors-and-fixes.md).

## 5. Screenshot inventory

These are filenames confirmed from the study conversation; the actual images remain in the user's local evidence folder unless separately approved and reviewed for inclusion.

| Screenshot | Caption |
|---|---|
| 18_x64dbg_Breakpoints.png | Enabled API breakpoints and zero hits in the captured session. |
| 19_x64dbg_Call-Stack.png | Current Notepad threads and system call stack. |
| 20_Ghidra_DLL-Memory-Map.png | PE memory map showing code and data section permissions. |
| 21_Ghidra_LoadLibraryA-Hash.png | Red-annotated static evidence of the observed hardcoded hexadecimal constant. |
| 22_Get-InjectedThread_Detection.png | Suggested filename for the captured detection output; screenshot file not independently verified. |
| 23_project_execution_timestamps.png | Recorded execution timestamps establish a VM-local investigation window. |
| 24_dns_domain_process_correlation.png | DNS query, UTC time and requesting program correlation. |
| 25_alternate_data_stream_verification.png | Verified ordinary primary stream; no additional streams observed. |
| 26_hidden_artifact_hex_analysis.png | Read-only byte-level inspection of an authorized evidence artifact. |
| 27_flag_fragment_decoding_and_discovery.png | Encoded-data observation and decoding; screenshot contains assessment material and is retained privately. |
| 28_base64_flag_fragment_decoding.png | Decoding and review of encoded training data; screenshot retained privately. |
| [29_htb_academy_module_completion.png](29_htb_academy_module_completion.png) | Official completion screen, published with the author's approval; [HTB Academy module](https://academy.hackthebox.com/app/module/266). |

Earlier screenshot labels refer to private evidence. The approved module completion screenshot is available in this repository.

For future evidence, save originals separately and label any annotations. Review screenshots for credentials, active lab IP addresses, personal identifiers, flags, proprietary course content and live memory data before publishing. Never include runnable payloads or raw memory dumps in a portfolio repository.
