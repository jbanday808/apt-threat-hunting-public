# Investigation report: Known-process memory control

[Memory walkthrough](README.md) · [DFIR overview](../README.md) · [Separate HashWhisker report](../../../hunts/hashwhisker/incident-report.md)

**Date:** December 19, 2026 HST. **Disposition:** Training complete. No production incident.

**Question:** Could Volatility recover the process deliberately left running in the lab VM?

| Source | Observation |
| --- | --- |
| Live control | PowerShell listed Notepad++ as PID **9952** before capture. The VM displayed its start at **07:20:33 HST**. |
| RAM acquisition | FTK Imager 8.3.1.6 reported the raw memory capture completed successfully. No pagefile or AD1 packaging was selected. |
| Memory examination | Volatility 3 2.28.2 `windows.pslist --pid 9952` returned `notepad++.exe`, PID **9952**, PPID **8524**, creation **2026-12-19 17:20:33 UTC**. |
| Optional log comparison | The lab's Splunk Sysmon Event 1 matched the host, process name and PID at approximately the same start time. |

**Finding:** The captured process matched the live control. The separate Splunk observation verifies delivery of one process-start record, not continuous logging or any network coverage.

**Limits:** The memory image and its private evidence register are not published. A memory checksum value and post-analysis integrity check were not independently verified for this public report. The exercise did not extract application content or look for malware; it did not prove a system was uncompromised.

**Next action:** Close the training case. Retain the capture only under applicable lab retention rules and document disposition. Validate network collection separately before reporting any network negative.
