# SOC337 – Troubleshooting Errors and Fixes

[Incident report](incident-report.md) · [Investigation commands](investigation-commands.md) · [Incident response index](../README.md)

**What is troubleshooting?** Identifying why a step did not produce the expected result and correcting it without changing the original evidence.

The following are the observed issues and practical checks from the authorized SOC337 phishing investigation. Missing evidence is recorded as a limitation rather than treated as proof that activity did not occur.

## 1. VPN and endpoint access

**Issue:** The investigation required access to the assigned Windows training endpoint. A generic HTB VPN profile or an active tunnel by itself did not establish that the correct endpoint was reachable.

**Fix:** Use the VPN configuration and connection details supplied for the specific SOC Range endpoint. Confirm the VPN client reports `Initialization Sequence Completed`, connect with the approved Remote Desktop client, and verify the endpoint shown in the lab interface. Do not publish VPN profiles, credentials or connection identifiers.

**Result:** The analyst reached the assigned Windows training environment and recovered archive evidence.

## 2. Log search showed unrelated dates

**Issue:** The initial Log Management view displayed records dated September 26, 2025, rather than the March 6–7, 2025 incident window.

**Fix:** Filter records by the incident's date range, known account and relevant email or endpoint indicators. Correlate the original alert with browser and native Windows timestamps, and distinguish the displayed event time from UTC where possible.

**Result:** Browser access and archive download/extraction activity were identified in the incident window. The alert and log display timestamp differences were not silently reconciled.

## 3. PowerShell event output was truncated

**Issue:** The initial Sysmon search returned abbreviated messages such as `Process Create:...`, hiding process details.

**Fix:** Display the full event messages using `Format-List` instead of a shortened table view.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} |
    Where-Object {$_.Message -match 'nvidiaupdate\.zip'} |
    Format-List TimeCreated,Id,Message
```

**Result:** Three archive-related process records were examined, including the two download attempts and PowerShell extraction.

## 4. Distinguishing file reputation and actual execution

**Issue:** The suspicious domain and recovered ZIP archive had different reputation results, and two download attempts targeted the same file path.

**Fix:** Search the exact recovered archive hash separately from the domain, verify file metadata and use the native process logs to reconstruct the sequence. Do not attribute the final ZIP to a particular download source without supporting evidence.

**Result:** The archive's SHA-256 and MD5 were verified; VirusTotal reported 17/68 detections for the ZIP, while 14/92 applied to the domain.

## 5. Extracted files included suspicious scripts and driver-like components

**Issue:** Finding files in an extracted directory did not establish whether any script or driver was executed or installed.

**Fix:** Inventory the directory and read scripts as plain text using the read-only commands in the [investigation command reference](investigation-commands.md). Avoid executing the scripts or loading drivers.

**Result:** Five components were identified, including two scripts with conditional download logic. Downstream script execution and driver installation remained unconfirmed.

## 6. Containment and closure

**Issue:** Removing the phishing email alone did not isolate the affected endpoint or prove that the payload was removed.

**Fix:** Verify the email action in Email Security and use Endpoint Security to confirm containment. Classify the alert based on the correlated evidence; keep eradication and full recovery as separate, unverified steps.

**Result:** Email removal and endpoint isolation were verified. The reopened simulator report recorded True Positive, 100% success and score 25.

[Return to the SOC337 incident report](incident-report.md).
