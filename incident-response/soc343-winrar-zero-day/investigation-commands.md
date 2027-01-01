# SOC343 – Investigation and Remediation Commands

[Back to the incident report](incident-report.md) · [Redacted evidence screenshots](incident-report.md#evidence-screenshots-redacted) · [Incident response index](../README.md)

The following individual PowerShell and Windows commands were recorded during SOC343. Repeated checks are consolidated except where they demonstrate before-and-after verification. Commands are for the authorized HTB lab only; no malicious code or archives were executed by the analyst. Redacted placeholders are not literal paths or keys; substitute only independently verified values in an authorized environment. Early log-coverage checks were performed on the previous lab VM and identified a connection mismatch. The correct lab VM was subsequently connected and its evidence verified.

### Evidence collection and analysis

**1. Verify the host** — Identify the connected computer.

```powershell
hostname
```

**2. Verify the user** — Confirm the session account.

```powershell
whoami
```

**3. Check the time** — Record the VM's investigation time.

```powershell
Get-Date
```

**4. Check the time zone** — Confirm UTC for accurate timeline correlation.

```powershell
Get-TimeZone
```

**5. Set the incident start time** — Translate the alert's UTC start time to the VM's local clock.

```powershell
$start = ([datetimeoffset]'2025-08-15T20:00:00Z').LocalDateTime
```

**6. Set the incident end time** — Limit the first event search to the relevant time window.

```powershell
$end = ([datetimeoffset]'2025-08-15T21:00:00Z').LocalDateTime
```

**7. Set the Sysmon log name** — Reuse the correct Windows event-log channel.

```powershell
$log = 'Microsoft-Windows-Sysmon/Operational'
```

**8. Search process events in the incident window** — Look for WinRAR or the alert's exact process identifier; this search initially returned no events on the wrong lab VM.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1
    StartTime=$start
    EndTime=$end
} | Where-Object {
    $_.Message -match 'WinRAR\.exe|<REDACTED_PROCESS_GUID>'
} | Format-List TimeCreated,Id,Message
```

**9. Check log coverage** — Verify whether Sysmon is enabled and contains records.

```powershell
Get-WinEvent -ListLog $log | Select-Object LogName,IsEnabled,RecordCount
```

**10. Check the oldest record** — Identify the earliest available event.

```powershell
Get-WinEvent -LogName $log -Oldest -MaxEvents 1 | Select-Object TimeCreated,Id
```

**11. Check the newest record** — Identify the latest available event. A large date range does not prove continuous coverage.

```powershell
Get-WinEvent -LogName $log -MaxEvents 1 | Select-Object TimeCreated,Id
```

**12. Search without the incident time filter** — Troubleshoot missing records and check for the known file and process.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1,11
} | Where-Object {
    $_.Message -match '<REDACTED_PROCESS_GUID>|msedge\.dll|WinRAR\.exe'
} | Select-Object TimeCreated,Id,Message | Format-List
```

**13. Check the known DLL location** — The initial check on the previous VM returned False; after connecting to the affected workstation the correct artifact was recovered.

```powershell
Test-Path -LiteralPath '<REDACTED_DLL_PATH>'
```

**14. Set the DLL evidence path** — Store the exact path from the alert for subsequent read-only checks.

```powershell
$file = '<REDACTED_DLL_PATH>'
```

**15. Confirm whether the DLL exists** — On the affected workstation the initial check returned True.

```powershell
Test-Path -LiteralPath $file
```

**16. Inspect the DLL metadata** — Confirm file size and UTC timestamps; 723,136 bytes and creation at 20:31:28 UTC.

```powershell
Get-Item -LiteralPath $file |
    Select-Object Name,Length,FullName,CreationTimeUtc,LastWriteTimeUtc
```

**17. Verify the DLL's SHA-256** — Confirm the recovered file matches the alert.

```powershell
Get-FileHash -LiteralPath $file -Algorithm SHA256
```

**18. Correlate the file-creation events** — Review Sysmon Event ID 11 for the exact alert process identifier.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=11
} | Where-Object {
    $_.Message -match '<REDACTED_PROCESS_GUID>'
} | Format-List TimeCreated,Id,Message
```

**19. Correlate the original process** — Review Sysmon Event ID 1 to verify WinRAR version, archive opening and process identity.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1
} | Where-Object {
    $_.Message -match '<REDACTED_PROCESS_GUID>'
} | Format-List TimeCreated,Id,Message
```

**20. Set the recovered archive path** — Record the exact confirmed malicious archive location.

```powershell
$archive = '<REDACTED_ARCHIVE_PATH>'
```

**21. Set the suspicious shortcut path** — Record the exact confirmed malicious Startup shortcut location.

```powershell
$shortcut = '<REDACTED_STARTUP_SHORTCUT_PATH>'
```

**22. Inspect the archive and shortcut metadata** — Record their names, sizes and timestamps without launching either file.

```powershell
Get-Item -LiteralPath $archive,$shortcut |
    Select-Object Name,Length,CreationTimeUtc,LastWriteTimeUtc
```

**23. Calculate their SHA-256 hashes** — Correlate the two additional indicators with their existing VirusTotal reputation reports.

```powershell
Get-FileHash -LiteralPath $archive,$shortcut -Algorithm SHA256
```

**24. Search for DLL-load evidence** — Event ID 7 returned no records, so successful DLL loading remained unconfirmed.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=7
} | Where-Object {
    $_.Message -match 'msedge\.dll'
} | Format-List TimeCreated,Id,Message
```

**25. Search process events for suspicious file references** — Identify persistence-related process activity using existing telemetry.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName=$log
    ID=1
} | Where-Object {
    $_.Message -match 'msedge\.dll|Updater\.lnk'
} | Format-List TimeCreated,Id,Message
```

**26. Check antivirus protection** — Defender was enabled, but real-time protection was disabled.

```powershell
Get-MpComputerStatus |
    Select-Object AntivirusEnabled,RealTimeProtectionEnabled
```

**27. Attempt a targeted scan of the DLL** — The scan returned 0x80070002; the original file path was no longer present.

```powershell
Start-MpScan -ScanType CustomScan -ScanPath '<REDACTED_DLL_PATH>'
```

**28. Attempt a targeted scan of the shortcut** — The scan returned without an error; this did not establish successful removal.

```powershell
Start-MpScan -ScanType CustomScan -ScanPath '<REDACTED_STARTUP_SHORTCUT_PATH>'
```

**29. Review recorded Defender detections** — No detections were returned; automated quarantine was not verified.

```powershell
Get-MpThreatDetection |
    Format-List InitialDetectionTime,ThreatID,ActionSuccess,Resources
```

**30. Recheck shortcut presence** — Confirm whether remediation is still needed.

```powershell
Test-Path -LiteralPath $shortcut
```

**31. Recheck archive presence** — Confirm whether remediation is still needed.

```powershell
Test-Path -LiteralPath $archive
```

### Targeted eradication and verification

> **Important:** The following destructive actions were performed only on the identified and contained lab workstation after evidence was preserved, paths were verified, and the analyst confirmed removal. Do not repeat these changes blindly in production. Full endpoint recovery and malware scanning remain recommended.

**32. Remove the confirmed malicious shortcut** — Targeted manual removal in the contained lab VM, after evidence collection and confirmation.

```powershell
Remove-Item -LiteralPath $shortcut -Confirm
```

**33. Remove the confirmed malicious archive** — Targeted manual removal in the contained lab VM, after evidence collection and confirmation.

```powershell
Remove-Item -LiteralPath $archive -Confirm
```

**34. Search for remaining DLL copies** — Read-only search of the relevant temporary directory. No matching files were returned.

```powershell
Get-ChildItem -LiteralPath '<REDACTED_TEMP_DIRECTORY>' -Filter 'msedge.dll' -File -Recurse -ErrorAction SilentlyContinue |
    Select-Object FullName,Length
```

**35. Verify the original DLL path is absent** — This returned False.

```powershell
Test-Path -LiteralPath $file
```

**36. Verify the shortcut is absent** — This returned False.

```powershell
Test-Path -LiteralPath $shortcut
```

**37. Verify the archive is absent** — This returned False.

```powershell
Test-Path -LiteralPath $archive
```

**38. Query the suspicious registry value** — Read-only query; the value referenced the suspicious DLL. Review and validate the affected key before remediation.

```powershell
reg query "<REDACTED_REGISTRY_KEY>" /ve
```

**39. Clear the verified malicious default registry value** — Targeted removal of only the identified malicious value, not its entire registry branch, in the contained training VM. The analyst confirmed the action.

```powershell
reg delete "<REDACTED_REGISTRY_KEY>" /ve
```

**40. Verify the registry value is cleared** — The result reported (value not set), confirming the targeted value was removed.

```powershell
reg query "<REDACTED_REGISTRY_KEY>" /ve
```

[Return to the SOC343 incident report](incident-report.md).
