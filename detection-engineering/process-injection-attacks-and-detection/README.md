# HTB Academy – Process Injection Attacks and Detection (Defensive)

[Detection Engineering](../README.md) | [Portfolio home](../../README.md)

**Status:** 96.77% complete (30 of 31 sections, January 1, 2027 HST)  
**Training:** HTB Academy, Detection Engineer learning path  
**Environment:** Authorized Windows lab accessed from a Kali Linux VM  
**Current section:** Skills Assessment (in progress)

## Overview

Process injection is the misuse of a program's memory or execution flow to carry out unauthorized work. I studied how to recognize suspicious processes, memory regions, threads, libraries and Windows telemetry, and how to correlate observations from multiple sources.

## Detailed study guide

**[Open the detailed, complete, step-by-step guide](docs/detailed-step-by-step-guide.md)**

The guide retains the original APC explanation and diagrams and covers local and remote DLL injection, thread execution hijacking, APC, TLS callbacks, section view mapping, PE injection, process hollowing and reflective code loading. Each explanation includes plain-language definitions, examples, defensive warning signs and a key takeaway.

## Study resources

| Resource | Description |
|---|---|
| [Quick-reference cheat sheet](docs/cheat-sheet.md) | All module topics and defensive investigation workflow |
| [Defensive commands](docs/detection-commands.md) | Individual commands and what they do |
| [Vocabulary and Windows APIs](docs/vocabulary.md) | Beginner-friendly terminology |
| [MITRE ATT&CK and detection mapping](docs/detection-mapping.md) | Techniques, event IDs and telemetry |
| [Lab findings and screenshot inventory](evidence/lab-findings.md) | Sanitized evidence and observations |
| [References and scope](docs/references.md) | Course coverage and official documentation |

## Key accomplishments

- Correlated Windows Security, Sysmon and threat-intelligence telemetry.
- Reviewed process and thread activity, memory properties and static DLL analysis using Ghidra.
- Documented suspicious committed private executable memory using Get-InjectedThread.
- Classified findings by evidence and confidence without claiming a real-world compromise.

**Next step:** Complete the final skills assessment. This portfolio contains original defensive study notes, not injection implementations, executable payloads, credentials, assessment answers or live production evidence.
