# HTB Academy – Process Injection Attacks and Detection

[Detection Engineering](../README.md) | [Portfolio home](../../README.md)

**Progress:** 96.77% (30/31 sections, January 1, 2027 HST)  
**Current section:** Skills Assessment  
**Environment:** Authorized Windows lab accessed from Kali Linux.

Studied Windows process injection, static analysis, memory forensics and defensive detection using Sysmon, ETW-TI, Ghidra, x64dbg, and Get-InjectedThread.

## Detailed, Complete, Step-by-Step Guide

**[Read the complete guide (17 steps)](docs/detailed-step-by-step-guide.md)**

| Defensive investigation | Technique explanations |
|---|---|
| [1. Lab artifacts](docs/detailed-step-by-step-guide.md#step-1--identify-the-lab-artifacts) | [9. APC injection](docs/detailed-step-by-step-guide.md#step-9--understand-apc-injection-from-a-defenders-perspective) |
| [2. Process inventory](docs/detailed-step-by-step-guide.md#step-2--review-the-process-inventory) | [10. Local injection](docs/detailed-step-by-step-guide.md#step-10--understand-local-self-process-injection) |
| [3. Account creation](docs/detailed-step-by-step-guide.md#step-3--review-account-creation-records) | [11. Remote DLL injection](docs/detailed-step-by-step-guide.md#step-11--understand-remote-dll-injection-t1055001) |
| [4. Group membership](docs/detailed-step-by-step-guide.md#step-4--review-local-group-membership-changes) | [12. Thread execution hijacking](docs/detailed-step-by-step-guide.md#step-12--understand-thread-execution-hijacking-t1055003) |
| [5. Account state](docs/detailed-step-by-step-guide.md#step-5--verify-account-state) | [13. TLS callback injection](docs/detailed-step-by-step-guide.md#step-13--understand-tls-callback-injection-t1055005) |
| [6. Process telemetry](docs/detailed-step-by-step-guide.md#step-6--correlate-recorded-process-activity) | [14. Section view mapping](docs/detailed-step-by-step-guide.md#step-14--understand-section-view-mapping-injection) |
| [7. Sealighter telemetry](docs/detailed-step-by-step-guide.md#step-7--locate-sealighter-telemetry) | [15. PE injection](docs/detailed-step-by-step-guide.md#step-15--understand-portable-executable-injection-t1055002) |
| [8. Memory evidence](docs/detailed-step-by-step-guide.md#step-8--interpret-existing-memory-evidence) | [16. Process hollowing](docs/detailed-step-by-step-guide.md#step-16--understand-process-hollowing-t1055012) |
| — | [17. Reflective code loading](docs/detailed-step-by-step-guide.md#step-17--understand-reflective-code-loading-t1620) |

## Additional resources

- [Cheat sheet](docs/cheat-sheet.md)
- [Defensive commands and explanations](docs/detection-commands.md)
- [Windows vocabulary and API glossary](docs/vocabulary.md)
- [MITRE ATT&CK and detection mapping](docs/detection-mapping.md)
- [Sanitized lab findings and screenshots index](evidence/lab-findings.md)
- [References and scope](docs/references.md)

**Scope:** Authorized defensive training and evidence analysis; final assessment in progress.
