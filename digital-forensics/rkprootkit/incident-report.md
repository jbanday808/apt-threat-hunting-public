# TheHive-style incident report: RKPRootkit lab exposure

[Digital forensics](README.md) · [Static analysis and monitoring](../../malware/rkprootkit/README.md) · [Proactive threat hunt](../../threat-hunt/rkprootkit/README.md)

**Category:** CAT 0: Training and Exercises (portfolio lab label). No production system was in scope.  
**Disposition:** Scoped investigation closed. Sample presence and quarantine of one copy were confirmed. Driver execution and compromise were not confirmed. No incident severity was assigned; **Severe** was Defender’s alert severity.

**Summary:** On **December 20, 2026**, the **Senior Forensic Analyst** matched the archived Windows driver's full SHA-256 in an offline Kali review. The analyst reported copying the sample into the Windows lab without executing it. Microsoft Defender detected the Downloads copy as **Trojan:Win64/RootkitDrv!MSR** and successfully quarantined it. A second copy was hashed on Windows, but Defender did not record remediation for that path during the targeted scan. The preserved evidence was verified before the lab returned to a pre-transfer snapshot.

## The 5 Ws

- **Who:** The Senior Forensic Analyst handled the evidence. Defender reported the detection and action; it did not identify a process responsible for a driver load.
- **What:** One native x86-64 Windows driver, matched by full SHA-256. Quarantine applied to the Downloads copy only.
- **When:** The VM displayed detection at **07:56:02** and quarantine at **07:56:22** on December 20. Use the raw event XML for UTC if reconstructing the detailed event timeline.
- **Where:** One Windows 11 training VM and a separate offline Kali environment. Original private paths and device identifiers are omitted or generalized.
- **Why:** Validate evidence handling and determine whether the available records support a driver-load finding, without running the sample.

## Timeline and evidence

| Evidence | Verified result | Limit |
| --- | --- | --- |
| Static identity | The archive entry matched the published SHA-256. Kali reported PE32+, native, x86-64, six sections. | No malware runtime analysis was performed. |
| Preserved Defender | Event **1116**, record **3146**, detected the Downloads driver. Event **1117**, record **3147**, recorded successful quarantine of that copy. | Defender did not verify remediation of the second copy. A completed targeted scan did not remove it. |
| Preserved Sysmon | **0 exact matches among 21 retained Event 6 records with SHA-256**. | **0 Event 6 records** in the **17:30–18:30 UTC** hunt window, so driver-load coverage there was unverified. |
| Preserved System log | **0 Event 7045 records** in the same window. | No service installation observed in that log and window; not proof no driver loaded. |
| Splunk | **19** Defender records in the 24-hour search. Local records **3146** and **3147** were not found in Splunk. | The cause of the delivery gap was not established. |
| Evidence handling and recovery | The log-only AD1 and FTK verification report were preserved externally. The external AD1 matched SHA-256 and reopened in FTK. All three known Windows sample paths were absent at the post-revert check; Defender was active. | No full Windows disk or memory acquisition. Checks at known paths do not establish that a VM is universally clean. |

A separate synthetic Kali image held only a training note. Autopsy displayed it; Sleuth Kit recovered matching bytes and both original inputs passed their baseline checks. This validated the evidence-handling workflow, not behavior by the rootkit.

**Closure decision:** Close the lab investigation only. Do not claim driver execution, persistence, attribution, or a production compromise. Do not restore quarantined files.

**Next action:** Validate Event 6 and SHA-256 collection on an approved known-good lab endpoint. Compare expected local events to Splunk by record ID and UTC before treating a no-match as evidence of coverage.

**ATT&CK:** [T1014 Rootkit](https://attack.mitre.org/techniques/T1014/) is the hunt context, not an observed technique.
