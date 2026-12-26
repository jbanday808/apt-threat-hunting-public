# Digital forensics and evidence preservation

[Back to walkthrough](../../threat-hunt/patchwork/README.md)

**What is digital forensics?** Examining preserved records to understand past activity. For example, an exported Windows event log can show when a process started, independently of whether an alert was created.

Five static files, the YARA rule manifest and 13 Windows evidence files were verified. The Windows set included Sysmon, Defender, Task Scheduler, two Noriben report sets and timezone details.
![Figure 32: All 13 exported Windows evidence files verified before restore.](../../threat-hunt/patchwork/screenshots/32_windows_forensic_evidence_integrity.png)

*Figure 32: All 13 exported Windows evidence files verified before restore.*

A separate copy of the Task Scheduler log was not located in the restored VM. If a trusted preserved copy exists, review it without reopening the suspect snapshot:

~~~powershell
Get-WinEvent -Path .\TaskScheduler.evtx | Where-Object {$_.Message -match 'BraveUpdate'} | Select TimeCreated,Id,Message
~~~
**Purpose:** Search an already-preserved local log for task-related records.

If the path is missing, record the gap. Registration and action execution are different events.

**Scope:** No forensic disk-image acquisition or confirmed Autopsy/TSK recovery took place. Integrity checks confirm file contents remained unchanged between checks, not that the VM is malware-free.

[Evidence collection and review](../../dynamic-analysis/patchwork/README.md#step-8--preserve-and-review-the-evidence)
