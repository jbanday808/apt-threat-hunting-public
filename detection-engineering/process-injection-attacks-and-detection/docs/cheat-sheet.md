# Process Injection Attacks and Detection — beginner cheat sheet

**Author:** James Banday  
**Purpose:** Study and SOC investigation reference  
**Progress:** 100% (31/31 sections), completed January 1, 2027 HST.

## Step 1 — Understand process injection (Introduction, sections 1–4)

**Process injection:** Code executes within a process other than the one an analyst might expect. A legitimate application can therefore have unusual memory or thread activity.

- **Process:** A running program; for example, Notepad.
- **Thread:** A unit of work within that process; think of a worker inside the program.
- **DLL:** A reusable collection of code that applications can load.
- **Kernel:** The operating system's core that coordinates hardware, memory, and CPU resources.
- **Shellcode:** Compact machine instructions; a suspicious sample may contain it. Its presence alone does not prove malicious execution.
- **Fileless activity:** Activity that can reside in memory rather than in a conventional executable file. It may still leave logs, caches, or other artifacts.

**Analyst's three questions:** Which process is involved? What abnormal memory or thread behavior occurred? What independent evidence corroborates the observation?

**Evidence primer:** Check process creation and parent/child relationships, process access, image loads, thread creation, and memory scan findings. A single API, high privilege, or executable page is not conclusive. Section 3's full primer text was not supplied; this summary reflects general defensive principles.

## Step 2 — Learn Windows internals and lab tools (Getting Started, sections 5–7)

| Concept | Simple explanation |
|---|---|
| User mode | Applications run with restricted access to system resources. |
| Kernel mode | The operating system and drivers run with greater privilege. |
| Virtual memory | A process's logical address space, managed by Windows. |
| PEB / TEB | Structures describing process or thread state. |
| Handle | A reference Windows uses to access a resource. |
| PID / TID | Identifiers for a process and thread. |
| Stack / call stack | Tracks work and function calls in a thread. |
| Instruction pointer (EIP/RIP) | Identifies the current instruction location. |
| PE file | Windows' standard executable and DLL format. |
| Entry point | The program's declared starting location. |
| Import / export tables | Describe external functions used or functions made available. |

**Lab environment:** Windows training VM accessed from Kali/HTB. Keep the lab isolated, use authorized scope, and preserve a clean snapshot. Source code, executable samples and compiled DLLs are different artifacts; identify their names, file types and architecture before analysis. Compilation was covered conceptually; record existing artifact properties without building or running new payloads.

**ETW** (Event Tracing for Windows) captures events supplied by components called providers. A controller manages the tracing session; a consumer reads event records. **ETW-TI** offers security-relevant activity but is not an ordinary broadly accessible provider. Use existing, authorized sensor telemetry only. Sealighter-TI was presented as a lab collection tool.

## Step 3 — Local and remote injection (sections 8–11)

### Local/self injection

The unusual code resides in the same running program. Analysts inspect whether a thread starts in private executable memory, outside expected image-backed code.

1. Identify the existing suspicious process and timestamp.
2. Review its memory regions and thread list with an approved viewer or scanner.
3. Document unusual call-stack locations, permission flags, and module backing.
4. Compare against normal behavior; legitimate applications may also create dynamic executable memory.

### Remote DLL injection — T1055.001

One process causes a DLL to be loaded in another process. A DLL is not inherently suspicious; its origin, signature, path and surrounding activity matter.

1. Review existing Sysmon process-access and image-load events.
2. Correlate source and target process identities; check signer and DLL path.
3. Review remote-thread events if present and memory-scan findings.
4. Document the suspected activity and confidence; do not infer success from access alone.

Relevant tools: Process Hacker, Process Explorer, Sysmon, Moneta and PE-sieve.

## Step 4 — Thread execution hijacking (TEH; sections 12–14)

**T1055.003:** The execution state of an already-running thread is changed. Unlike a typical remote-thread case, a new thread might not be created.

- **SIR** is the course abbreviation for Suspend, Inject, Resume. It describes a technique family, not a detection rule.
- Gazer, associated with Turla, was presented as a historical example; association is not evidence that my lab involved an actual threat actor.

**Defensive workflow:**

1. Identify anomalous process access and memory activity.
2. Search already collected thread-context or thread-state telemetry.
3. Examine call stacks and any existing thread start/address observations.
4. Correlate timestamps and process identities; a missing Sysmon Event 8 is not proof nothing happened.
5. Record an evidence-supported conclusion.

Key telemetry: Sysmon 1/10, relevant ETW-TI context events, JonMon and EDR records, memory analysis.

## Step 5 — Asynchronous procedure call (APC; sections 15–17)

**T1055.004:** An APC is a Windows mechanism for requesting work in a particular thread. An adversary can abuse it. **Early Bird APC** is a course example involving an early lifecycle of a process.

1. Review process creation and abnormal parent/child relationships.
2. Search existing APC-related sensor records and memory alerts.
3. Compare activity with expected software behavior.
4. Correlate source, target, thread identifier and timestamp.

Key observations: JonMon APC event 26 in the course environment; ETW-TI APC events where available; Elastic behavioral alerts. An APC call can be entirely legitimate.

## Step 6 — TLS callback injection (sections 18–19)

**T1055.005:** Thread Local Storage (TLS) supports thread-specific data. TLS callbacks are legitimate routines Windows may call around process or thread initialization. Suspicious callbacks can indicate altered executable behavior.

1. Open the provided executable for static inspection in Ghidra, CFF Explorer or PE-bear; do not execute it.
2. Review file structure and whether the TLS directory is present.
3. Record unusual metadata and compare with a known-good file if available.
4. Combine static observations with existing runtime evidence.

A TLS directory alone is not malicious. Do not infer compromise simply because a callback exists.

## Step 7 — Section view mapping (sections 20–22)

A memory section can be shared across processes. Section mapping can be abused for unexpected code execution, but is also used by normal Windows software.

1. Review existing memory views and region type (private, mapped or image).
2. Find available ETW-TI map-view records and related process activity.
3. Correlate source process, target process and a mapped region's base address recorded in the event data.
4. Confirm through independent memory-scan or EDR findings where possible.

Course example: ETW-TI `KERNEL_THREATINT_TASK_MAPVIEW`. No standalone ATT&CK sub-technique ID is assigned in these notes without evidence of the broader behavior.

## Step 8 — Portable executable (PE) injection (sections 23–24)

**T1055.002:** PE injection involves executable-format content in a process where it would not normally reside.

1. Inspect existing suspicious memory findings with a lab-approved memory scanner.
2. Review process access, image information and related memory alerts.
3. Compare PE structure against the expected executable image.
4. Use EDR or JonMon findings to corroborate rather than treating scanner labels as proof.

Tools: Hollows Hunter, PE-sieve, CFF Explorer, Ghidra, Elastic, JonMon. Course examples included JonMon remote memory allocation and thread creation events.

## Step 9 — Process hollowing (sections 25–26)

**T1055.012:** A legitimate-looking process may contain memory content that does not match the file on disk.

1. Compare process path, command line, parent and signature against an expected baseline.
2. Look for existing Sysmon ProcessTampering (25) records.
3. Review memory-scanner findings and other process evidence for image inconsistencies.
4. Record differences and investigate legitimate possibilities before classifying.

A familiar filename is not proof that its current memory is trustworthy.

## Step 10 — Reflective code loading (sections 27–30)

**T1620:** Code is loaded directly in memory; ordinary image-load telemetry might not capture all relevant activity. Remote reflective DLL injection may also involve T1055 behavior, depending on the evidence.

**Static analysis workflow:**

1. Open the existing DLL in Ghidra from the isolated lab.
2. Confirm format and architecture; run default static analysis.
3. Examine Memory Map, Symbol Tree, and Defined Strings.
4. Review the decompiler as read-only evidence; use descriptive annotations without changing bytes.
5. Record visible indicators and uncertainty. An API hash is a numeric identifier for a function; it is not the SHA-256 digest of the file.

**Detection workflow:**

1. Use existing Sysmon process-access and remote-thread events where available.
2. Review previously collected memory-allocation and thread-context telemetry.
3. Inspect memory scans for committed private executable regions and unusual thread locations.
4. Verify the result with independent evidence. See [my lab findings](../evidence/lab-findings.md).

The LoadLibrary section demonstrated ordinary DLL loading and image-load telemetry. The reflective-loader section explored alternatives to the ordinary loading path at a conceptual level. Absence of an image-load event is not proof of reflective loading.

## Step 11 — Skills assessment (section 31; completed)

The practical assessment required analysis and classification of simulated suspicious injection activity. My defensive workflow:

1. **Scope:** Identify the training host, sample identity and time window. Preserve the initial state.
2. **Collect:** Capture existing process and thread information, event logs and approved scanner results.
3. **Analyze:** Compare process images, memory properties, known module paths, and behavioral evidence.
4. **Correlate:** Link timestamps, ProcessGuid where available, process IDs, thread IDs and relevant event providers.
5. **Classify:** Map supported findings to ATT&CK, separating observation from inference.
6. **Report:** Summarize effect, evidence, confidence, gaps and defensive recommendations.
7. **Preserve:** Save screenshots and sanitized notes; retain originals separately.

**Outcome:** The module and final skills assessment were completed. The completion screen displayed a +200 reward. See [assessment workflow](skills-assessment-defensive-workflow.md) and [troubleshooting and fixes](../troubleshooting/errors-and-fixes.md). No flags or assessment solutions are published here.

## Easy recall

**Identify → Collect → Correlate → Classify → Report → Preserve.**

A suspicious indicator is a lead, corroborating evidence is the reason for an investigation, and confirmed malicious activity requires supporting evidence and context.
