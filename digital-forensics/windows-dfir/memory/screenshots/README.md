# Notepad++ memory forensics: evidence screenshots

[Back to the walkthrough](../README.md) · [Incident report](../../../../incident-response/windows-dfir/memory-report.md) · [Matching Splunk control event](../../../../threat-hunt/hashwhisker/screenshots/41_splunk_notepad_control.png)

The process was intentionally started in an authorized training VM. Only screenshots are public, not the memory image or its checksum. Figures keep their original sequence across the separate galleries. Open a figure to see the full-sized image.

**How to read the figures:** Each screenshot shows one part of the authorized memory-forensics exercise. For example, compare Figure 34 (the known program's recorded ID and start time) with Figure 40 (the matching memory record). The screenshots establish the training result, not malicious activity.

## Record the known process and acquire memory

### Figure 34. Notepad++ process baseline

PowerShell records Notepad++ PID 9952 and its start time before memory capture.

<details>
<summary>View Figure 34</summary>

[![Notepad++ process baseline](34_notepad_process_baseline.png)](34_notepad_process_baseline.png)

</details>

### Figure 35. FTK capture memory menu

Opens the FTK Imager Capture Memory dialog.

<details>
<summary>View Figure 35</summary>

[![FTK capture memory menu](35_ftk_capture_memory_menu.png)](35_ftk_capture_memory_menu.png)

</details>

### Figure 36. FTK memory options

Sets the raw memory destination; pagefile and AD1 capture are not selected.

<details>
<summary>View Figure 36</summary>

[![FTK memory options](36_ftk_memory_options.png)](36_ftk_memory_options.png)

</details>

### Figure 37. FTK memory complete

FTK Imager reports that memory capture finished successfully.

<details>
<summary>View Figure 37</summary>

[![FTK memory complete](37_ftk_memory_complete.png)](37_ftk_memory_complete.png)

</details>

### Figure 38. Memory SHA-256 recorded

PowerShell computes a SHA-256 baseline for the capture. No later comparison is shown.

<details>
<summary>View Figure 38</summary>

[![Memory SHA-256 recorded](38_memory_sha256_recorded.png)](38_memory_sha256_recorded.png)

</details>

## Verify the capture in Volatility

### Figure 39. Volatility Windows info

Volatility reads the capture and identifies a 64-bit Windows system.

<details>
<summary>View Figure 39</summary>

[![Volatility Windows info](39_volatility_windows_info.png)](39_volatility_windows_info.png)

</details>

### Figure 40. Volatility Notepad++ match

Volatility lists Notepad++ PID 9952, parent PID 8524, and the matching start time.

<details>
<summary>View Figure 40</summary>

[![Volatility Notepad++ match](40_volatility_notepad_match.png)](40_volatility_notepad_match.png)

</details>
