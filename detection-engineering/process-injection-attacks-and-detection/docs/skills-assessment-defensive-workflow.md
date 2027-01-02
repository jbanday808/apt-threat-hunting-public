# Skills Assessment — Defensive Investigation Workflow

[Module overview](../README.md) | [Full study guide](detailed-step-by-step-guide.md) | [Troubleshooting](../troubleshooting/errors-and-fixes.md)

**Author:** James Banday  
**Training:** HTB Academy — Process Injection Attacks and Detection  
**Completion:** January 1, 2027 HST; all 31 sections completed (100%). The completion screen displayed a +200 reward.  
**Scope:** Authorized, isolated Windows training lab accessed from Kali Linux. This is an original defensive study guide, not an assessment answer key.

## Objective

Investigate simulated process-injection activity through existing endpoint telemetry, determine how programs and events relate, identify suspicious network and filesystem behavior, assess detection coverage, and communicate findings accurately.

## Skills demonstrated

| Area | Skill |
|---|---|
| Windows internals | Processes, threads, virtual memory, image-backed and private regions, PE structure |
| Endpoint visibility | Windows Security events, Sysmon, ETW-TI, Sealighter and EDR observations |
| Analysis | Static metadata review, existing debugger observations, process-tree and memory evidence |
| Investigation | PowerShell collection, timeline correlation, DNS review and file-creation review |
| Reporting | ATT&CK classification, evidence limitations, troubleshooting and sanitized documentation |

## Step 1 — Establish the investigation scope

Work in the authorized lab. Identify the sample already examined, preserve original evidence, and record the time window. Keep access credentials, lab IP details, exercise responses and raw event exports in private notes.

## Step 2 — Record the Windows VM's clock

```powershell
Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
Get-TimeZone
```

Displays the machine's local time and timezone. Event Viewer uses local time while Sysmon event details can contain UTC timestamps. Normalize timestamps before combining evidence.

## Step 3 — Collect existing security events

In Event Viewer, open Applications and Services Logs → Microsoft → Windows → Sysmon → Operational. Choose **Filter Current Log**, set a custom time range using the target machine's clock, and select relevant event categories.

For a read-only review of an authorized environment, define the start and end as the observed investigation times, not the time of this example:

```powershell
$start = Get-Date '2027-01-01 10:00:00'  # illustrative only
$end   = Get-Date '2027-01-01 10:30:00'  # replace both with observed times
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1,8,10,11,22,25
    StartTime = $start
    EndTime = $end
} | Select-Object TimeCreated, Id, RecordId
```

This retrieves recorded event metadata without executing a sample, altering logs, or publishing sensitive messages. Review full event details locally when needed.

| ID | What it records |
|---|---|
| 1 | Process creation |
| 8 | Remote thread creation |
| 10 | Process access |
| 11 | File creation |
| 22 | DNS queries |
| 25 | Process tampering |

Event coverage depends on Sysmon configuration and available sensors.

## Step 4 — Preserve and verify the evidence

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    StartTime = $start
    EndTime = $end
} | Select-Object TimeCreated, Id, RecordId |
Export-Csv -Path '.\investigation-event-index.csv' -NoTypeInformation
Get-Item -LiteralPath '.\investigation-event-index.csv'
Get-FileHash -LiteralPath '.\investigation-event-index.csv' -Algorithm SHA256
```

Creates a private evidence index, confirms it exists, and records a SHA-256 integrity digest. Preserve the original EVTX separately under approved evidence-handling procedures; an index is not a substitute for the raw log.

## Step 5 — Summarize and correlate process activity

```powershell
Import-Csv '.\investigation-event-index.csv' |
Group-Object Id | Select-Object Name, Count
```

Summarizes records by category. Review relevant process-creation, process-access and remote-thread data in the original log. Compare process GUIDs, parent relationships and timestamps; avoid equating a count of events with a count of injection techniques. Repeated executions and multiple events can result from a single behavior.

## Step 6 — Review suspicious network behavior

Review pre-existing Event ID 22 records in the scoped timeline. Establish which program requested each domain; distinguish normal operating-system or application traffic from unexplained behavior. A DNS lookup is not proof of a connection, a successful payload, or a specific function in a program. Do not contact the observed domains.

## Step 7 — Examine recorded filesystem evidence

Review Event ID 11 to identify files created during the investigation window. Verify attribution against the timeline and preserve approved evidence. Examine metadata, file attributes and data-stream information before interpreting an artifact. Use read-only inspection on isolated evidence copies; do not launch unfamiliar files.

For example, on an authorized evidence copy:

```powershell
Get-Item -LiteralPath '.\evidence-copy.bin' -Force |
    Select-Object Name, Length, Attributes, LastWriteTime
Get-FileHash -LiteralPath '.\evidence-copy.bin' -Algorithm SHA256
```

This shows metadata and integrity information. A file name or hidden attribute is not proof of maliciousness.

## Step 8 — Recognize encoding versus encryption

The lab reinforced that encoded data may not appear in a plaintext search. Encoding transforms a representation and does not necessarily protect its contents. Identify the expected format and document any analysis of non-executable data on an evidence copy. Assessment fragments, encoded values and final answers are intentionally excluded from this public guide.

## Step 9 — Assess technique classification and coverage

Map evidence to [MITRE ATT&CK T1055 — Process Injection](https://attack.mitre.org/techniques/T1055/) and, where supported, its specific sub-techniques. Compare existing endpoint and memory telemetry with process logs. Remote-thread creation can be observed, but process access alone cannot identify an injection technique; the absence of an Event 25 record is not evidence of absence of malicious activity. Record separate confidence levels for observations versus inferred techniques.

## Step 10 — Report, validate and preserve

1. Record observed behavior, timeline and affected program context.
2. Separate confirmed events from suspected technique classifications.
3. State evidence gaps, collection limitations and normal-behavior alternatives.
4. Preserve original evidence and sanitize portfolio excerpts.
5. Validate the lab result through the official training platform.

## Outcome

The final skills assessment and module were completed successfully. The completion screen verified this achievement on January 1, 2027 HST. The practical investigation strengthened my ability to distinguish suspicious activity from conclusive evidence, combine multiple telemetry sources, troubleshoot collection errors and communicate evidence-based findings.

This was a controlled simulation, not a production compromise. No assessment solutions, final flags, payloads, lab credentials, or raw memory captures are published.

## References

- [Microsoft Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Get-WinEvent documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent)
- [MITRE ATT&CK Process Injection](https://attack.mitre.org/techniques/T1055/)
- [HTB Academy](https://academy.hackthebox.com/)
