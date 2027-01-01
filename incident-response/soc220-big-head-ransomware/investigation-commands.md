# SOC220 – Investigation and Remediation Commands

[Back to the incident report](incident-report.md) · [Evidence inventory](screenshots/README.md) · [Incident response index](../README.md)

These are selected defensive PowerShell checks reconstructed from the investigation. Paths and username values are masked. Original raw exports remain private. Use this workflow only in an authorized lab; never execute a suspicious sample or delete evidence.

### Evidence collection and analysis

**1. Identify available logs** – Determine what telemetry is enabled.

```powershell
Get-WinEvent -ListLog '*Sysmon*','Security','*Defender*','*PowerShell*' |
  Select-Object LogName,RecordCount,IsEnabled
```

**2. Check timezone** – Normalize alert and endpoint timestamps.

```powershell
Get-TimeZone | Format-List Id,DisplayName,BaseUtcOffset
```

**3. Check oldest Sysmon record** – Establish the earliest retained record.

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -Oldest -MaxEvents 1 |
  Select-Object TimeCreated,Id
```

**4. Check oldest Security record** – Determine the available log history.

```powershell
Get-WinEvent -LogName 'Security' -Oldest -MaxEvents 1 |
  Select-Object TimeCreated,Id
```

**5. Correlate the incident window** – Use the verified UTC incident time, converted to endpoint-local time for this read-only query. Review Events 1, 11 and 15 for the confirmed suspicious artifact.

```powershell
$start = ([datetimeoffset]'2023-08-15T06:00:00Z').LocalDateTime
$end = ([datetimeoffset]'2023-08-15T07:00:00Z').LocalDateTime
Get-WinEvent -FilterHashtable @{
  LogName='Microsoft-Windows-Sysmon/Operational'
  ID=1,11,15
  StartTime=$start
  EndTime=$end
} | Where-Object {$_.Message -match 'free-netflix'} |
  Format-List TimeCreated,Id,Message
```

**6. Review audit log clearing** – Event 1102 records a cleared audit log; investigate context without inferring attribution.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';ID=1102;StartTime=$start;EndTime=$end} |
  Format-List TimeCreated,Id,Message
```

**7. Read the ransom note** – Review text only; avoid acting on its contents.

```powershell
Get-Content -LiteralPath '<REDACTED_RANSOM_NOTE_PATH>'
```

**8. Examine file metadata** – Inventory known affected user directories without executing files.

```powershell
Get-ChildItem -LiteralPath '<REDACTED_USER_DIRECTORY>' -File -Recurse -Force |
  Select-Object FullName,Extension,Length,LastWriteTime
```

**9. Search for unusual renaming** – A filename pattern is a lead, not confirmation of encryption.

```powershell
Get-ChildItem -LiteralPath '<REDACTED_USER_DIRECTORY>' -File -Recurse -Force |
  Where-Object {-not $_.Extension -and $_.Name -match '^[A-Za-z0-9+_-]{8,}={0,2}$'} |
  Select-Object FullName,Length,LastWriteTime
```

### Evidence preservation

**10. Set the approved staging directory** – Local staging is not an off-host backup.

```powershell
$evidence = '<APPROVED_EVIDENCE_STAGING_DIRECTORY>'
New-Item -Path $evidence -ItemType Directory -Force
```

**11. Export Sysmon** – Preserve relevant endpoint telemetry.

```powershell
wevtutil epl 'Microsoft-Windows-Sysmon/Operational' "$evidence\Sysmon.evtx"
```

**12. Export Security logs** – Preserve audit evidence.

```powershell
wevtutil epl Security "$evidence\Security.evtx"
```

**13. Copy the ransom note** – Preserve the original and restrict access to the copy.

```powershell
Copy-Item -LiteralPath '<REDACTED_RANSOM_NOTE_PATH>' -Destination $evidence
```

**14. Export metadata** – Record files without collecting executable contents.

```powershell
Get-ChildItem -LiteralPath '<REDACTED_DOWNLOAD_DIRECTORY>' -File -Force |
  Select-Object Name,FullName,Length,CreationTime,LastWriteTime |
  Export-Csv "$evidence\DownloadArtifacts.csv" -NoTypeInformation
```

**15. Generate integrity hashes** – Exclude the manifest itself.

```powershell
$hashes = Get-ChildItem -LiteralPath $evidence -File |
  Where-Object {$_.Name -ne 'SHA256.csv'} |
  Get-FileHash -Algorithm SHA256
$hashes | Export-Csv "$evidence\SHA256.csv" -NoTypeInformation
```

**16. Verify manifest** – Review the four collected artifact hashes.

```powershell
Import-Csv "$evidence\SHA256.csv" | Format-List Algorithm,Hash,Path
```

### Targeted eradication and verification

Use the approved endpoint-security remediation workflow for confirmed artifacts. No bulk file deletion is recommended. Preserve evidence and document each authorized action.

**17. Inspect the confirmed Startup directory** – Verify absence of the identified components, not the cleanliness of the whole endpoint.

```powershell
Get-ChildItem -LiteralPath '<REDACTED_STARTUP_DIRECTORY>' -File -Force |
  Select-Object Name,Length,LastWriteTime
```

**18. Review active processes** – Inspect process inventory for independently verified suspicious activity.

```powershell
Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ExecutablePath
```

**19. Review startup inventory** – Investigate unrecognized entries before changes.

```powershell
Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User
```

**20. Check Defender status** – Confirm antivirus and real-time protection state.

```powershell
Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated
```

**21. Review Defender detections** – Historical detections do not establish current activity.

```powershell
Get-MpThreatDetection | Format-List ThreatID,InitialDetectionTime,ActionSuccess,Resources
```

**22. Start an approved full scan** – Only after collecting evidence and with authorized endpoint protection.

```powershell
Start-MpScan -ScanType FullScan
```

**23. Verify scan history** – Final completion and result were not available in the supplied evidence.

```powershell
Get-MpComputerStatus | Format-List FullScanStartTime,FullScanEndTime,FullScanAge
```

[Return to the SOC220 incident report](incident-report.md).
