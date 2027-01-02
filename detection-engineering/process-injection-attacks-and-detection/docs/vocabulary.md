# Windows and security vocabulary

## Core concepts

| Term | Plain-language meaning |
|---|---|
| Process / thread | A running program / one stream of work in that program. |
| PID / TID | Process identifier / thread identifier; numbers can be reused. |
| DLL / EXE | Reusable Windows library / executable program. |
| PE / PE32+ | Windows executable file structure / commonly a 64-bit PE format. |
| x86 / x64 | 32-bit / 64-bit processor architecture. |
| API / native API | A function that requests an OS or library service; native APIs are lower-level Windows interfaces. |
| Kernel / user mode | Privileged OS core / ordinary application execution boundary. |
| Handle / access mask | Reference to an object / permissions associated with a request. |
| PEB / TEB | Process Environment Block / Thread Environment Block, metadata about running program and thread state. |
| VAD | Virtual Address Descriptor; OS bookkeeping for virtual memory ranges. |
| Stack / call stack | Temporary working storage / the chain of function calls in a thread. |
| Register / context | CPU working value / snapshot of thread execution state. |
| EIP / RIP | 32-bit / 64-bit instruction pointer. |
| Base address / region size | Start of a memory range / its size in bytes. |
| RVA / VA | Address relative to an image base / virtual address in a process. |
| Entry point / DllMain | Declared starting location / conventional DLL entry routine. |
| IAT / EAT | Import Address Table / Export Address Table; information used to locate functions. |
| Relocation | Adjusting address references when an image is not loaded at its preferred base. |
| Section / mapped view | A memory object and a process-visible range associated with it. |
| Shellcode | Machine instructions embedded as data; defensively inspect existing artifacts without executing them. |
| API hash | Numeric representation of a function identifier; distinct from a file digest. |
| SHA-256 | Cryptographic file fingerprint used to identify and verify evidence copies. |
| PE header / sections | File metadata and organized code/data areas. |
| .text / .rdata / .data | Common code, read-only data, and writable data sections. |
| TLS / callback | Per-thread storage and a routine invoked by an expected lifecycle event. |
| APC | Asynchronous Procedure Call; queued work associated with a thread. |
| SIR | Suspend, Inject, Resume; a name for a thread-hijacking technique family. |
| Process hollowing | A process whose in-memory image differs from its expected executable. |
| Reflective loading | Loading code directly in process memory rather than relying solely on normal file-backed loading. |
| Static / dynamic analysis | Inspect without execution / observe existing behavior in a controlled environment. |
| Decompiler / disassembler | Reconstructs higher-level code-like text / displays machine instructions as assembly. |
| Breakpoint | Pause point for observing a program's execution. |
| IOC / behavior indicator | Observable sign that may warrant investigation; no single indicator establishes compromise. |
| ETW / ETW-TI | Event Tracing for Windows / security-relevant threat-intelligence provider. |
| ELAM | Early Launch Anti-Malware; Windows protection architecture. |
| EDR / SIEM | Endpoint detection and response / centralized security event analysis. |
| EVTX | Windows event log file format. |
| MITRE ATT&CK | Knowledge base describing observable adversary behaviors. |

## Memory states, types and permissions

| Label | Meaning |
|---|---|
| MEM_COMMIT | Memory is committed for use. |
| MEM_RESERVE | Address space is reserved; it may not yet be backed for use. |
| MEM_FREE | Address space is available. |
| MEM_PRIVATE | Private allocation; not a mapped image or section. |
| MEM_IMAGE | A mapping associated with an executable image. |
| MEM_MAPPED | A mapping associated with a section or mapped file. |
| R / W / X | Read / write / execute permissions. |
| PAGE_READWRITE | Readable and writable memory. |
| PAGE_EXECUTE_READ | Readable and executable memory. |
| PAGE_EXECUTE_READWRITE (RWX) | Memory allows read, write and execution. Warrants context, not an automatic malware verdict. |
| AllocationProtect / Protect | Initial / current memory protection. |
| PathMismatch | A discrepancy between reported process paths; investigate context. |

## API names encountered in the module

These are vocabulary definitions for interpreting logs and existing analysis, not executable examples or an injection sequence. A function name alone does not indicate malicious use.

| API or family | What it represents in evidence |
|---|---|
| GetProcess / Get-Process / CreateToolhelp32Snapshot | Enumerating processes or obtaining a snapshot. |
| Thread32First, Thread32Next | Enumerating threads in a snapshot. |
| CreateProcessA, CreateProcessW | Requesting creation of a Windows process. |
| OpenProcess, OpenThread | Obtaining references to process or thread objects. |
| VirtualAlloc, VirtualAllocEx, NtAllocateVirtualMemory | Requesting virtual-memory allocation. |
| VirtualProtect, VirtualProtectEx, NtProtectVirtualMemory | Changing memory protection characteristics. |
| ReadProcessMemory | Reading data from a process's memory. |
| WriteProcessMemory, NtWriteVirtualMemory | Writing data to a process's memory. |
| VirtualQueryEx | Inspecting memory-region properties. |
| GetThreadContext, SetThreadContext, NtSetContextThread | Reading or altering a thread's execution context. |
| SuspendThread, ResumeThread, NtResumeThread | Pausing or resuming thread execution. |
| CreateThread | Creating a thread within the current process. |
| CreateRemoteThread, NtCreateThreadEx, RtlCreateUserThread | Thread creation functionality often relevant to cross-process investigation. |
| NtQueryInformationThread | Retrieving thread information through a native interface. |
| QueueUserAPC, NtQueueApcThread | Queueing asynchronous work associated with threads. |
| NtCreateSection, NtMapViewOfSection, NtUnmapViewOfSection | Section objects and memory mappings. |
| LoadLibrary, LoadLibraryA, LoadLibraryW | Loading a module using a conventional loader interface. |
| GetProcAddress | Looking up an exported function. |
| GetMappedFileName, QueryFullProcessImageName | Retrieving file or process image information. |
| NtQueryInformationProcess | Requesting native process information. |
| RtlMoveMemory, memcpy | Copying data in memory. |
| WaitForSingleObject | Waiting for an object or operation. |
| FlushInstructionCache | Synchronizing the processor's instruction cache. |
| DllMain, MessageBox | A DLL entry routine and a Windows message dialog respectively. |

Source scope: terms from the provided course excerpts and supporting Windows investigation vocabulary; exact operating-system semantics depend on the specific function variant. Consult [Microsoft Windows API documentation](https://learn.microsoft.com/windows/win32/api/) for official details.
