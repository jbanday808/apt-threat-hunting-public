# HTB Academy – Process Injection Attacks and Detection

[Detection Engineering](../README.md) | [Portfolio home](../../README.md)

**Progress:** 100% (31/31 sections) — Completed January 1, 2027 HST  
**Achievement:** Skills Assessment completed; module completion screen displayed +200 reward.  
**Environment:** Authorized Windows lab accessed from Kali Linux.

[![HTB Academy — Process Injection Attacks and Detection module completed](evidence/29_htb_academy_module_completion.png)](https://academy.hackthebox.com/app/module/266)

*Click the completion screenshot to open the [official HTB Academy module](https://academy.hackthebox.com/app/module/266).*

Studied Windows injection techniques and defensive analysis using Sysmon, ETW-TI, Ghidra, x64dbg and Get-InjectedThread. Correlate process, memory and thread evidence before classifying activity; preserve sanitized findings for review.

## Detailed, Complete, Step-by-Step Guide

**[Full guide — all 17 steps](docs/detailed-step-by-step-guide.md#guide-navigation)**

| Step | Topic | What to look for |
|:---:|---|---|
| 1–8 | **[Defensive investigation](docs/detailed-step-by-step-guide.md#step-1--identify-the-lab-artifacts)** | Identify processes, correlate Windows logs, and document evidence. |
| 9 | **[APC injection](docs/detailed-step-by-step-guide.md#step-9--understand-apc-injection-from-a-defenders-perspective)** | Misuse of Windows thread scheduling; look for unusual thread activity. |
| 10 | **[Local injection](docs/detailed-step-by-step-guide.md#step-10--understand-local-self-process-injection)** | Unexpected code within the same process; inspect memory permissions. |
| 11 | **[Remote DLL injection](docs/detailed-step-by-step-guide.md#step-11--understand-remote-dll-injection-t1055001)** | Unexpected library in another process; review access and module loads. |
| 12 | **[Thread execution hijacking](docs/detailed-step-by-step-guide.md#step-12--understand-thread-execution-hijacking-t1055003)** | Changes to an existing thread; examine thread context and memory. |
| 13 | **[TLS callback injection](docs/detailed-step-by-step-guide.md#step-13--understand-tls-callback-injection-t1055005)** | Abnormal startup-related callbacks; review executable metadata. |
| 14 | **[Section view mapping](docs/detailed-step-by-step-guide.md#step-14--understand-section-view-mapping-injection)** | Unexpected shared-memory views; correlate mapping telemetry. |
| 15 | **[PE injection](docs/detailed-step-by-step-guide.md#step-15--understand-portable-executable-injection-t1055002)** | Unexpected executable content in memory; review memory-scanner findings. |
| 16 | **[Process hollowing](docs/detailed-step-by-step-guide.md#step-16--understand-process-hollowing-t1055012)** | Mismatch between a process's disk image and memory. |
| 17 | **[Reflective code loading](docs/detailed-step-by-step-guide.md#step-17--understand-reflective-code-loading-t1620)** | Unusual in-memory code; examine private executable regions. |

## Completion and accomplishments

- Completed all 31 sections and the final practical skills assessment.
- Correlated process creation, remote-thread, process access, DNS, and file-creation telemetry; reviewed 118 process-related events and 301 file-creation records in the recorded investigation windows.
- Practiced Windows memory and PE concepts, static evidence review, defensive detection, artifact verification, and incident reporting.
- Documented collection and analysis errors, corrective actions, and evidence limitations.

**[Final skills assessment — step-by-step defensive workflow](docs/skills-assessment-defensive-workflow.md)** | **[Troubleshooting and fixes](troubleshooting/errors-and-fixes.md)**

## Study resources

- [Quick-reference cheat sheet](docs/cheat-sheet.md)
- [Defensive commands](docs/detection-commands.md)
- [Vocabulary and APIs](docs/vocabulary.md)
- [MITRE ATT&CK and detection mapping](docs/detection-mapping.md)
- [Sanitized lab findings and screenshots index](evidence/lab-findings.md)
- [References and scope](docs/references.md)

**Scope:** Completed defensive training and evidence analysis in an authorized lab. Assessment answers, flags, credentials, and raw sensitive artifacts are not published.
