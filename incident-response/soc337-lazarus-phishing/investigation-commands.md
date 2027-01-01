# SOC337 – Investigation Commands

[Back to the incident report](incident-report.md) · [Incident response index](../README.md)

The following individual commands were recorded during the SOC337 investigation. All are read-only evidence checks; no recovered scripts were executed. Repeated checks are consolidated. Run only against an authorized lab endpoint.

**1. Inspect the recovered archive** — Record the file's name, size, location and last modification time.

```powershell
Get-Item 'C:\Users\LetsDefend\nvidiaupdate.zip' | Select-Object Name,Length,FullName,LastWriteTime
```

**2. Calculate the SHA-256** — Verify the identity of the recovered archive.

```powershell
Get-FileHash 'C:\Users\LetsDefend\nvidiaupdate.zip' -Algorithm SHA256
```

**3. List extracted files** — Identify the five components without opening or executing them.

```powershell
Get-ChildItem 'C:\Users\LetsDefend\nvidiadrive' | Select-Object Name,Length,LastWriteTime
```

**4. Calculate the MD5** — Record a second file fingerprint for correlation.

```powershell
Get-FileHash 'C:\Users\LetsDefend\nvidiaupdate.zip' -Algorithm MD5
```

**5. Search Sysmon process creation** — Find process events mentioning the recovered archive.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} | Where-Object {$_.Message -match 'nvidiaupdate\.zip'} | Select-Object TimeCreated,Id,Message
```

**6. Expand the process event details** — Display the complete messages to review timestamps, process identities and parent relationships.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1} | Where-Object {$_.Message -match 'nvidiaupdate\.zip'} | Format-List TimeCreated,Id,Message
```

**7. Read the VBScript as text** — Inspect the recovered script without executing it.

```powershell
Get-Content -LiteralPath 'C:\Users\LetsDefend\nvidiadrive\update.vbs'
```

**8. Read the batch script as text** — Review its intended behavior without executing it.

```powershell
Get-Content -LiteralPath 'C:\Users\LetsDefend\nvidiadrive\gobatch.bat'
```

[Return to the SOC337 incident report](incident-report.md).
