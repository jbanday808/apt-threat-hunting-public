# Troubleshooting and Fixes — Process Injection Attacks and Detection

[Module overview](../README.md) | [Defensive assessment workflow](../docs/skills-assessment-defensive-workflow.md)

**Purpose:** Document observed investigation difficulties, corrective actions, and lessons learned during the completed controlled HTB Academy lab. Commands are read-only or create local analysis reports; they do not execute samples or alter endpoint protections.

| # | Issue / symptom | Cause or interpretation | Fix / verified outcome |
|---|---|---|---|
| 1 | Unsure which date and time to use in Event Viewer | Analyst's local clock differed from the Windows lab clock. | Queried the VM's time and correlated recorded Sysmon timestamps; selected the appropriate VM-local window. |
| 2 | Event count did not answer technique count | One behavior may produce multiple event records or repeated runs. | Grouped evidence by event category and correlated process identity and time, rather than counting individual events as different techniques. |
| 3 | Remote-thread event displayed an unknown target image | The rendered event did not resolve the process name. | Compared available process creation and access records using recorded identifiers; documented the correlation and its limits. |
| 4 | No Event ID 25 in the filtered results | The event type may not cover the observed behavior; telemetry can be incomplete. | Reported zero observed process-tampering records for the scoped export; did not treat this as evidence that tampering or injection was impossible. |
| 5 | `Get-Item` returned `PathNotFound` / `ItemNotFoundException` for the exported report | The expected report did not exist in the current directory. | Exported existing telemetry to a known output location, verified the file with `Get-Item`, and reopened the saved report. |
| 6 | DNS output contained several domains without clear attribution | Queries included routine system and application activity. | Compared domain-query timestamps and requesting program context; excluded routine traffic from the suspicious-activity finding and retained uncertainty about specific code origins. |
| 7 | Initial plaintext search returned no match | A negative text search does not establish absence; data may be encoded or stored differently. | Reviewed the file attributes and format on the authorized artifacts, recorded that encoded data was present, then validated the exercise result privately. |
| 8 | `Get-Item` could not find a previously identified artifact despite file existence | A hidden file attribute affected the normal view. | Used `Get-Item -Force` on the known artifact and verified that it existed; no attributes or contents were changed. |
| 9 | Unsure whether the hidden artifact contained an alternate data stream | A hidden attribute does not imply a separate data stream. | Reviewed stream metadata; the artifact had only its primary stream. |
| 10 | Debugger showed enabled breakpoints with zero hits | Breakpoint configuration is not evidence of execution. | Preserved the screenshot and treated it as configuration/observation evidence only. Did not infer successful API execution. |
| 11 | Static analysis did not label an API identifier | A decompiler may not resolve a numeric identifier automatically. | Documented the observation and marked the identity as inferred rather than presenting it as a verified fact. |

## Useful verification commands

These examples operate on approved evidence, not on arbitrary files. Replace the illustrative paths with your own evidence copies.

```powershell
Get-Location
Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
Get-TimeZone
```

Confirms the working directory and local clock.

```powershell
Test-Path -LiteralPath '.\investigation-event-index.csv'
Get-Item -LiteralPath '.\investigation-event-index.csv'
```

Confirms whether the saved report exists before trying to open it. If false, verify the export location and recreate the report from existing evidence instead of rerunning the sample.

```powershell
Get-Item -LiteralPath '.\evidence-copy.bin' -Force |
    Select-Object Name, Length, Attributes, LastWriteTime
```

Displays metadata, including hidden attributes, without modifying the file.

```powershell
Get-Item -LiteralPath '.\evidence-copy.bin' -Stream * -Force |
    Select-Object Stream, Length
```

On NTFS, this describes the data streams of a specified evidence copy. It does not prove that anything malicious is present.

## Lessons learned

- Confirm the clock, directory and output path first.
- Preserve existing data rather than repeating suspicious execution to recreate missing logs.
- Use process GUIDs and timestamps for stronger correlation.
- Negative results, unresolved labels and missing events are limitations, not proof of absence.
- Keep actual lab indicators, flags, answers and raw captures private. Share the defensive method and the learning outcomes.
