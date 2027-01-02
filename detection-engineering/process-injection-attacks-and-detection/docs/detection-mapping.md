# Defensive detection and MITRE ATT&CK mapping

## Behavioral categories

| Learning topic | ATT&CK | Evidence to review |
|---|---|---|
| General process injection / local code activity | [T1055](https://attack.mitre.org/techniques/T1055/) for supported cross-process behavior; local-only execution may not map directly | Process identity, memory backing, thread addresses, context |
| Remote DLL injection | [T1055.001](https://attack.mitre.org/techniques/T1055/001/) | Process access, unexpected DLL or image-load events, remote-thread records |
| Thread execution hijacking | [T1055.003](https://attack.mitre.org/techniques/T1055/003/) | Abnormal thread context and memory behavior; correlate access and thread state |
| APC injection | [T1055.004](https://attack.mitre.org/techniques/T1055/004/) | APC-related telemetry, unusual process lifecycle and memory activity |
| TLS callback injection | [T1055.005](https://attack.mitre.org/techniques/T1055/005/) | Static TLS metadata anomalies and corroborating runtime behavior |
| Section view mapping | T1055 family, if supported by actual cross-process activity | Mapped memory, source and target process, existing map-view telemetry |
| PE injection | [T1055.002](https://attack.mitre.org/techniques/T1055/002/) | Memory scanner findings for unexpected PE content and process relationships |
| Process hollowing | [T1055.012](https://attack.mitre.org/techniques/T1055/012/) | Image inconsistency, tampering telemetry, comparison to expected file |
| Reflective code loading | [T1620](https://attack.mitre.org/techniques/T1620/) | Executable private regions, abnormal thread context, and other supporting evidence; map T1055 as well only if cross-process behavior is established |

Mapping is based on evidence, not the name of a tool or sample. ATT&CK is a classification reference, not a determination of compromise.

## Sysmon event IDs

| ID | Event | Why review it |
|---|---|---|
| 1 | Process Create | Establish process path, parent, user context and times. |
| 7 | Image Load | Review loaded modules, signatures and image path when configured. |
| 8 | CreateRemoteThread | Investigate recorded cross-process thread creation, including source/target and start location. |
| 10 | ProcessAccess | Shows a process opened another process; check context and permissions. |
| 25 | ProcessTampering | Investigate reported process image modification or related tampering. |

Sysmon is a telemetry service, not a verdict engine. Event 7 and some other events depend on configuration. PID reuse can create false associations; use ProcessGuid and timestamps when available. [Official Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).

## Other sources shown in the course

| Source | Example observed event family | Investigation use |
|---|---|---|
| JonMon | 2 Remote Process Access; 4 Image Load; 18 Remote Thread Creation; 26 QueueUserAPC; 32 RemoteAllocateVirtualMemory | Compare source, target, thread and timestamp. These IDs are from the training setup; confirm mapping against the installed version. |
| ETW-TI / Sealighter-TI | ALLOCVM, WRITEVM, MAPVIEW, SETTHREADCONTEXT, QUEUEUSERAPC task names | Correlate memory and thread events already collected in the authorized environment. Names and coverage vary by provider version. |
| Memory scanners | Moneta, PE-sieve, Hollows Hunter | Identify regions or image mismatches for additional review. |
| EDR | Elastic behavior detections | Correlate alerts with raw evidence, rather than accepting severity as proof. |

## Confidence rubric

- **Observed:** Exact event fields, screenshot or tool result recorded.
- **Suspected:** Indicators align with a technique but further evidence is required.
- **Corroborated:** Multiple independent sources point to the same behavior.
- **Inconclusive:** Key telemetry is absent, contradictory, or inaccessible.

Maintain a timeline with UTC or explicitly labeled local time, source, target, IDs, evidence reference and confidence. Do not treat missing logs as proof of a clean system.
