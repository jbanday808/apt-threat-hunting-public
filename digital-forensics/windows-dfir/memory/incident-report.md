# TheHive-style incident report: Notepad++ memory forensics lab

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a lab label. Live RAM was captured on an authorized training VM; no production incident was investigated.

**Summary:** On **December 19, 2026 HST (December 19 UTC)**, the Senior Forensic Analyst recorded the live Notepad++ process with PowerShell, captured RAM using FTK Imager 8.3.1.6, and found the same process with Volatility 3 2.28.2. A separate Splunk review found a corresponding Sysmon Event 1. The activity was classified as **CAT 0: Training and Exercises**. It verified the training workflow, not malicious activity.

## The 5 Ws

- **Who:** The Senior Forensic Analyst intentionally opened Notepad++ and collected and reviewed the capture. No adversary was identified or sought.
- **What:** Volatility listed `notepad++.exe` as **PID 9952**, **parent PID 8524**, with a creation time matching the live baseline.
- **When:** Notepad++ started at **17:20:33 UTC (7:20:33 a.m. HST)** on December 19. Splunk displayed the corresponding Event 1 about one second later. The exact RAM capture completion time is not stated in this report.
- **Where:** An authorized Windows lab VM; the memory image was handled locally and was not published.
- **Why:** Confirm that a process observed before acquisition could be found in the resulting memory image and corroborated in process-start telemetry.

**Evidence timeline (December 19 UTC):** **17:20:33** known process start → **about 17:20:34** Sysmon Event 1 → FTK RAM capture completed afterward → Volatility matched PID 9952 and its creation time. There was no security alert.

**Disposition:** Lab complete. The memory row matched the known process, and the Splunk event validated delivery of one process-start record. The RAM checksum value and post-analysis integrity check were not independently verified for this public report. No malware, compromise or network activity was established by this exercise.

**Next action:** Keep RAM and its evidence register private under the lab retention rules. Verify network telemetry independently before making a network finding.

**MITRE ATT&CK mapping:** None. A known benign process in memory and a matching process-start event do not establish attacker behavior.

[Memory walkthrough](README.md) · [DFIR case index](../README.md) · [Separate HashWhisker hunt report](../../../threat-hunt/hashwhisker/incident-report.md)
