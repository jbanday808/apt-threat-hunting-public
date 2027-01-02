# HTB Academy – Process Injection Attacks and Detection

[Detection Engineering](../README.md) | [Portfolio home](../../README.md)

**Progress:** 96.77% (30/31 sections, January 1, 2027 HST)  
**Current section:** Skills Assessment  
**Environment:** Authorized Windows lab accessed from Kali Linux.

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

## Study resources

- [Quick-reference cheat sheet](docs/cheat-sheet.md)
- [Defensive commands](docs/detection-commands.md)
- [Vocabulary and APIs](docs/vocabulary.md)
- [MITRE ATT&CK and detection mapping](docs/detection-mapping.md)
- [Sanitized lab findings and screenshots index](evidence/lab-findings.md)
- [References and scope](docs/references.md)

**Scope:** Defensive training and evidence analysis; final assessment in progress.
