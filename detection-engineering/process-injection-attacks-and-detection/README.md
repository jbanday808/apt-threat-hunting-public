# HTB Academy – Process Injection Attacks and Detection (Defensive)

[Detection Engineering](../README.md) | [Portfolio home](../../README.md)

**Status: In progress — 96.77% (30 of 31 sections, January 1, 2027 HST)**  
**Training:** Hack The Box Academy, Detection Engineer learning path  
**Professional development:** 8 hours on December 30, 2026 (HST)  
**Environment:** Authorized HTB Windows lab, accessed from a Kali Linux VM  
**Current section:** Skills Assessment (Section 31, in progress)

## Expanded study reference

A consolidated beginner-friendly reference now covers all 11 module topics, preserving the defensive emphasis of this portfolio.

| Document | What it covers |
|---|---|
| [Step-by-step cheat sheet](docs/cheat-sheet.md) | Process injection concepts, memory, detection workflows and assessment preparation |
| [Defensive command reference](docs/detection-commands.md) | Individual commands with plain-language explanations |
| [Windows and API vocabulary](docs/vocabulary.md) | Glossary of process, thread, memory and API terminology |
| [Detection and MITRE ATT&CK mapping](docs/detection-mapping.md) | Event IDs, telemetry, and evidence-supported technique classification |
| [Sanitized lab findings](evidence/lab-findings.md) | Debugger, static analysis and memory-detection observations |
| [References and scope](docs/references.md) | Sources, coverage and evidence limitations |

## 1. What is process injection?

Process injection is a technique that causes an existing program to run unwanted code. A security analyst looks for unusual activity involving running programs, their memory, or their threads, and compares that activity with other evidence.

**Thread execution hijacking (TEH):** Abuse of a running program's existing thread (a worker inside a program).

**Asynchronous Procedure Call (APC) injection:** Abuse of a normal Windows task-scheduling feature to make an existing program perform unauthorized tasks.

This guide documents my defensive investigation and training progress. It does not provide injection implementations, payloads, credentials, or lab answer keys.

## 2. My progress so far

| HTB section | Status | Accomplishment |
|---|---|---|
| TEH – Implementation and Debugging | Completed | Examined lab artifacts and correlated recorded Windows account, group, and process evidence. |
| TEH – Detection Opportunities | Completed | Identified the Sealighter log and reviewed a memory-related event; the first detection exercise was verified. |
| Intro to APC Injection | Completed | Learned how misuse of Windows scheduling can lead to unexpected program behavior and what defenders should investigate. |
| APC and TLS callback detection | Completed | Reviewed process, scheduling, PE metadata and existing risk indicators. |
| Section View Mapping, PE Injection, Process Hollowing | Completed | Studied ETW-TI, JonMon, memory scanners and process tampering telemetry. |
| Reflective Code Injection and Detections | Completed | Reviewed Ghidra static analysis and Get-InjectedThread detection evidence. |
| Skills Assessment (Section 31) | In progress | Final assessment not yet completed. |

The course dashboard displayed **96.77% (30 of 31 sections)** on January 1, 2027 HST. Overall module completion has not yet been claimed. Earlier rows above reflect the initial study checkpoint and the newer rows reflect the updated module coverage.

## 3. Tools and evidence sources

| Tool or source | Purpose |
|---|---|
| Kali Linux VM | Access the authorized lab environment. |
| Windows PowerShell | Read recorded events and inspect the existing system state. |
| Windows Security log | Review account creation and local group membership changes. |
| Sysmon | Review recorded process activity. |
| Sealighter / Windows threat-intelligence telemetry | Examine recorded memory-related activity. |
| MITRE ATT&CK | Classify the behavior for defensive reporting. |

## 4. Step-by-step defensive investigation

All examples below are read-only. Use them only on a system you are authorized to inspect.

### Step 1 – Identify the lab artifacts

```powershell
Get-ChildItem
```

**What it does:** Lists files and folders in the current location.

**What I learned:** Identify the available lab material and understand its purpose before interpreting the evidence. A file name alone does not prove malicious behavior.

### Step 2 – Review the process inventory

```powershell
Get-Process | Select-Object ProcessName, Id
```

**What it does:** Lists running programs and their process IDs.

**What I learned:** A process ID identifies a currently running process. Take a baseline and use recorded evidence when reconstructing earlier activity; processes may have exited and IDs can be reused.

### Step 3 – Review account creation records

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4720} -MaxEvents 20 |
    Select-Object TimeCreated, Id
```

**What it does:** Finds recent Windows audit records of new user accounts. Review the relevant event in Event Viewer with sensitive details protected.

**Result:** One relevant account-creation event was observed in the lab. Its account identifier was used to correlate other records.

### Step 4 – Review local group membership changes

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4732,4733,4735} -MaxEvents 20 |
    Select-Object TimeCreated, Id
```

**What it does:** Finds recorded additions, removals, or changes involving local security groups.

**Result:** Two Event ID 4732 records showed that the same new lab account was added to the local Users and Administrators groups. The records shared a timestamp with the account-creation event and the member identifier matched.

**Why it matters:** Unexpected administrator membership can indicate an unauthorized privilege change. Legitimate administrators also create accounts, so verify the approved change and the surrounding context.

### Step 5 – Verify account state

```powershell
Get-LocalUser | Select-Object Name, Enabled, PasswordLastSet
```

**What it does:** Shows existing local accounts, whether they are enabled, and when passwords were last set.

**Result:** The new lab account was later confirmed enabled, and its password-set timestamp was recorded. This is an account-state check, not a password recovery procedure. No credentials are collected or published.

### Step 6 – Correlate recorded process activity

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Sysmon/Operational'
    Id=1
} -MaxEvents 20 | Select-Object TimeCreated, Id
```

**What it does:** Lists recent process-creation event timestamps from Sysmon.

**What I learned:** Compare Security and Sysmon records around the same event time. Use stable process identifiers and corroborating records when available. A timestamp match alone does not establish that one event caused another. Redact sensitive command-line details before sharing evidence.

### Step 7 – Locate Sealighter telemetry

```powershell
Get-WinEvent -ListLog * -ErrorAction SilentlyContinue |
    Where-Object { $_.LogName -match 'Sealighter|Threat.Intelligence' } |
    Select-Object LogName, RecordCount
```

**What it does:** Finds available threat-intelligence event logs and shows the number of records.

**Observed result:** Sealighter/Operational was present with 2,071 records at the time of the check.

### Step 8 – Interpret existing memory evidence

**What I did:** Reviewed recorded Sealighter threat-intelligence telemetry for memory-related activity and identified a memory commitment-size field.

**What I learned:** A memory measurement is a clue, not standalone proof of injection. Compare it to the process context, expected software behavior, and other available telemetry. The first detection question was verified in the lab.

### Step 9 – Understand APC injection from a defender's perspective

Normal scheduling is part of legitimate Windows operation. If that behavior is misused, unauthorized work may execute inside an existing program.

![APC Injection: A Defender's View](./diagrams/02_apc_injection_defenders_view_landscape.png)

*Figure 01 — APC injection conceptual overview and defensive warning signs.*

#### APC Injection – Complete Step-by-Step Explanation

**Malicious Intent Overview:** Malware behavior → Misuse of Windows scheduling → Potential unauthorized code execution.

1. **Normal Windows Application:** A legitimate program is running. Its threads carry out its everyday work.
   - **What is a thread?** A thread is a sequence of instructions that carries out work inside a program.
     - **Example:** A word processor's main thread responds when you type or click a button.
   - **What is a worker thread?** A worker thread is a type of thread that often handles background tasks so the program remains responsive.
     - **Example:** A word processor can save your document automatically while you continue typing.
   - **What to look for:** The expected application name, trusted publisher, and normal activity for the program.
2. **APC Task Queue:** Windows uses a task queue to organize work for threads. This is a normal and legitimate feature.
   - **What is a task queue?** A list of tasks waiting to be handled.
     - **Example:** When you send three documents to a printer, the print queue organizes the print jobs so the printer can handle each document when ready.
   - **What to look for:** Recorded scheduling or thread activity that differs from normal application behavior. Normal APC activity alone is not suspicious.
3. **Unexpected Task:** Malicious activity can misuse Windows scheduling, causing a legitimate program to perform unauthorized work.
   - **Example:** A calculator application suddenly attempts to access private documents instead of performing calculations.
   - **What to look for:** A program accessing sensitive files or performing actions outside its normal purpose.
4. **Observe Warning Signs:** Security tools monitor unusual program access, suspicious memory activity, and unexpected thread behavior. Unusual activity may indicate program misuse.
   - **Unusual program access**
     - **Example:** An unfamiliar program unexpectedly tries to access a running application.
   - **Suspicious memory activity**
     - **Example:** A normally predictable program shows an unexplained change in its memory activity.
   - **Unexpected thread behavior**
     - **Example:** A word processor suddenly performs an activity unrelated to editing documents.
   - **Example interpretation:** Security tools flag unusual events for investigation. A warning sign alone does not prove malware is present.
   - **What to look for:** Security alerts or recorded evidence of unusual access, memory activity, or thread behavior occurring together.
5. **Correlate and Investigate:** A security analyst reviews process, memory, and thread evidence together to determine whether the activity is legitimate or malicious.
   - **What is legitimate activity?** Normal, authorized activity that serves an intended purpose.
     - **Example:** An approved antivirus program scans files to protect a computer.
   - **What is malicious activity?** Unauthorized activity intended to cause harm, steal information, or compromise security.
     - **Example:** Malware secretly collects a person's private files.
   - **What to look for:** Matching timestamps and related evidence across security logs, endpoint alerts, and approved activity records.

**Key takeaway:** APC injection misuses a legitimate Windows feature. One warning sign alone is not proof of an attack.

## 5. Evidence and results

| Evidence | Recorded observation | Interpretation |
|---|---|---|
| Security 4720 | One relevant account creation | A new local account existed. |
| Security 4732 | Two relevant membership additions | Same account added to Users and Administrators. |
| Local account inventory | Enabled account; password-set timestamp recorded | Confirmed later account state. |
| Sysmon Event 1 | Process-creation evidence reviewed as a correlation source | Helps build a timeline. |
| Sealighter/Operational | 2,071 records at inventory time | Threat-intelligence telemetry was available. |
| Memory-related event | Commitment-size field identified | Relevant memory clue, not independent proof of injection. |

**Evidence limitations:** This is a controlled training environment. Findings reflect the specific lab evidence reviewed, not proof of a real-world incident, validated production detection rules, or live production monitoring.

## 6. Detection opportunities and MITRE ATT&CK

| Behavior | Defensive interpretation | ATT&CK reference |
|---|---|---|
| Unexpected code execution within an existing process | Correlate process and memory evidence | [T1055 – Process Injection](https://attack.mitre.org/techniques/T1055/) |
| Suspicious existing-thread behavior | Compare with expected program activity | T1055 (technique context) |
| Misuse of APC scheduling | Correlate unusual thread and endpoint telemetry | [T1055.004 – Asynchronous Procedure Call](https://attack.mitre.org/techniques/T1055/004/) |
| Unexpected local administrator group membership | Verify account ownership and approved change | Windows Security auditing |

## 7. Evidence-handling checklist

- Capture relevant event type, timestamp, log source, and a concise explanation.
- Use consistent time zones when comparing records.
- Remove host addresses, account identifiers, passwords, session details, and other sensitive information before publishing.
- Share sanitized observations rather than course answers, raw logs, or exploit artifacts.
- Distinguish verified evidence, inferred behavior, and open questions.

## 8. Skills practiced

- Windows event log analysis and process inventory.
- Account creation and privileged group membership correlation.
- Sysmon process telemetry and timeline review.
- Sealighter threat-intelligence log discovery and memory evidence interpretation.
- Thread execution hijacking and APC injection concepts from a defensive perspective.
- Evidence documentation, attack-technique classification, and detection coverage assessment.

## 9. Next steps

- Continue the final Skills Assessment (Section 31).
- Record additional verified findings and sanitized evidence; do not publish assessment solutions or answer keys.
- Update the module status after confirming completion.

## References

- [Microsoft Learn – Event 4720: A user account was created](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720)
- [Microsoft Learn – Event 4732: A member was added to a security-enabled local group](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732)
- [Microsoft Sysinternals – Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
- [MITRE ATT&CK – Process Injection](https://attack.mitre.org/techniques/T1055/)
- [HTB Academy](https://academy.hackthebox.com/)
