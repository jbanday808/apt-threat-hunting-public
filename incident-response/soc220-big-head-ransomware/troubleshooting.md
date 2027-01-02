# SOC220 – Troubleshooting Errors and Fixes

[Incident report](incident-report.md) · [Investigation commands](investigation-commands.md) · [Evidence inventory](screenshots/README.md) · [Response and mitigation](incident-response-and-mitigation.md)

**What is troubleshooting?** Investigating unexpected results without confusing missing evidence with proof that an incident did not occur.

Run each command individually in an authorized lab. Replace angle-bracket placeholders with the correct authorized local evidence paths. Do not execute malware or delete evidence.

## 1. No matching Sysmon or Security process events

**Issue:** Initial 03:00–04:00 queries returned no matches. Endpoint records showed relevant activity around 06:18–06:25.

**Fix:** Check log coverage and normalize the source timestamps before searching the corrected incident window.

**Step 1 – Identify available logs.**

```powershell
Get-WinEvent -ListLog '*Sysmon*','Security','*Defender*','*PowerShell*' -ErrorAction SilentlyContinue | Select-Object LogName,RecordCount,IsEnabled
```

**Step 2 – Check the endpoint timezone.**

```powershell
Get-TimeZone | Format-List Id,DisplayName,BaseUtcOffset
```

**Step 3 – Review the oldest retained Sysmon event.**

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -Oldest -MaxEvents 1 | Select-Object TimeCreated,Id
```

**Step 4 – Review the oldest retained Security event.**

```powershell
Get-WinEvent -LogName 'Security' -Oldest -MaxEvents 1 | Select-Object TimeCreated,Id
```

**Step 5 – Set the corrected UTC investigation window, converted to the endpoint's local time.**

```powershell
$start = ([datetimeoffset]'2023-08-15T06:00:00Z').LocalDateTime
```

```powershell
$end = ([datetimeoffset]'2023-08-15T07:00:00Z').LocalDateTime
```

**Step 6 – Search process and file telemetry for the suspected executable.**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';ID=1,11,15;StartTime=$start;EndTime=$end} | Where-Object {$_.Message -match 'free-netflix'} | Format-List TimeCreated,Id,Message
```

**Step 7 – Review Security process creation, if auditing was enabled.**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4688;StartTime=$start;EndTime=$end} | Where-Object {$_.Message -match 'free-netflix'} | Format-List TimeCreated,Id,Message
```

**Step 8 – Review the record of audit log clearing, if available.**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';ID=1102;StartTime=$start;EndTime=$end} | Format-List TimeCreated,Id,Message
```

**Result:** Sysmon Events 1, 11 and 15 corroborated acquisition, extraction, launch and follow-on file creation. Security Event 1102 indicated audit log clearing; its cause was not established. The original empty query did not prove there was no execution.

## 2. Unexpected file extensions

**Issue:** The `.poop` search returned no matches, but Base64-looking filenames were present.

**Fix:** Inspect actual file metadata and naming patterns. Compare them with the ransom note and verified hashes rather than assuming filename changes establish encryption.

**Step 1 – Set the affected user profile location.**

```powershell
$profileRoot = '<REDACTED_USER_DIRECTORY>'
```

**Step 2 – Search for the assumed extension.**

```powershell
Get-ChildItem -LiteralPath $profileRoot -Filter '*.poop' -File -Recurse -Force -ErrorAction SilentlyContinue | Select-Object FullName,Length,LastWriteTime
```

**Step 3 – Identify unusual extensionless filenames.**

```powershell
Get-ChildItem -LiteralPath $profileRoot -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {-not $_.Extension -and $_.Name -match '^[A-Za-z0-9+_-]{8,}={0,2}$'} | Select-Object FullName,Length,LastWriteTime
```

**Step 4 – Examine metadata for known encoded download filenames.**

```powershell
Get-ChildItem -LiteralPath (Join-Path $profileRoot 'Downloads') -File -Force | Where-Object {$_.Name -in 'ZnJlZS1uZXRmbGl4Ljd6','ZnJlZS1uZXRmbGl4LmV4ZQ=='} | Format-List Name,FullName,Length,CreationTime,LastWriteTime
```

**Result:** Big Head identification was corroborated, but actual file-content encryption remained unverified. The simulator's accepted file-type answer was No.

## 3. Automated ransomware categorization returned unknown

**Issue:** Two ID Ransomware attempts returned unknown.

**Fix:** Use independently corroborated hash, ransom-note and endpoint evidence. Do not upload sensitive documents or obtain live malware.

**Step 1 – Read a preserved ransom note as text only.**

```powershell
Get-Content -LiteralPath '<REDACTED_RANSOM_NOTE_PATH>'
```

**Step 2 – Calculate SHA-256 only if the matching original file is available in approved isolated evidence.**

```powershell
Get-FileHash -LiteralPath '<AUTHORIZED_ORIGINAL_FILE_PATH>' -Algorithm SHA256
```

The known alert SHA-256 can be checked through approved hash-only reputation services. A renamed or altered file may have a different hash.

**Result:** Big Head was identified despite inconclusive classification services. VirusTotal reputation and the recorded alert hash supported the family assessment; neither proves encryption or exfiltration.

## 4. SHA-256 manifest file was locked

**Error:** Get-FileHash could not read SHA256.csv because it was being written.

**Cause:** The output manifest was included in its own input file list.

**Fix:** Preserve evidence first, then calculate hashes into memory before writing the CSV. Explicitly exclude the manifest.

**Step 1 – Set the approved staging directory.**

```powershell
$evidence = '<APPROVED_EVIDENCE_STAGING_DIRECTORY>'
```

**Step 2 – Calculate hashes separately from the output file.**

```powershell
$hashes = Get-ChildItem -LiteralPath $evidence -File | Where-Object {$_.Name -ne 'SHA256.csv'} | Get-FileHash -Algorithm SHA256
```

**Step 3 – Write the manifest.**

```powershell
$hashes | Export-Csv "$evidence\SHA256.csv" -NoTypeInformation
```

**Step 4 – Review the completed manifest.**

```powershell
Import-Csv "$evidence\SHA256.csv" | Format-List Algorithm,Hash,Path
```

**Step 5 – Count the collected artifact records.**

```powershell
(Import-Csv "$evidence\SHA256.csv").Count
```

**Result:** Four collected files were locally staged and hashed: Sysmon and Security logs, a ransom note, and download metadata. The count was four. This does not establish a secure off-host backup.

## 5. Identified Startup files were not all present

**Issue:** Initial inspection showed only one of three previously logged suspicious files.

**Fix:** Verify the suspected location and compare present files against historical records. Use approved endpoint-security quarantine/remediation, preserving evidence before removal.

**Step 1 – Identify the affected user's Startup directory.**

```powershell
$startup = Join-Path $profileRoot 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
```

**Step 2 – Inspect the three recorded filenames.**

```powershell
Get-ChildItem -LiteralPath $startup -File -Force | Where-Object {$_.Name -in 'Xarch.exe','archive.exe','1.exe'} | Format-List Name,FullName,Length,LastWriteTime
```

**Step 3 – Verify specific artifact absence.**

```powershell
'Xarch.exe','archive.exe','1.exe' | ForEach-Object {[pscustomobject]@{Name=$_;Present=(Test-Path -LiteralPath (Join-Path $startup $_))}}
```

**Step 4 – Recheck the inspected directory after authorized remediation.**

```powershell
Get-ChildItem -LiteralPath $startup -File -Force
```

**Step 5 – Review active processes and Startup entries for other suspicious activity.**

```powershell
Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ExecutablePath
```

```powershell
Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User
```

**Result:** The subsequent screenshot showed the Startup folder empty. This verifies the targeted location only, not endpoint-wide eradication.

## 6. No full scan history

**Issue:** FullScanStartTime and FullScanEndTime were blank; FullScanAge displayed 4294967295, indicating no recorded completed full scan history.

**Fix:** Confirm Defender status and run only an approved scan after evidence collection. Do not restart a scan already in progress.

**Step 1 – Check antivirus protection and signature status.**

```powershell
Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated
```

**Step 2 – Review current and historical scan status.**

```powershell
Get-MpComputerStatus | Select-Object FullScanStartTime,FullScanEndTime,FullScanAge
```

**Step 3 – Initiate the approved full scan if not already running.**

```powershell
Start-MpScan -ScanType FullScan
```

**Step 4 – Review scan-related Defender events.**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';ID=1000,1001,1002} -MaxEvents 20 | Select-Object TimeCreated,Id,Message
```

**Step 5 – Check scan completion and any recorded threat detections.**

```powershell
Get-MpComputerStatus | Format-List FullScanStartTime,FullScanEndTime,FullScanAge
```

```powershell
Get-MpThreatDetection | Format-List ThreatID,InitialDetectionTime,ActionSuccess,Resources
```

**Result:** A full scan started; its final result remains pending. Historical detections and an empty Startup folder do not establish complete recovery.

## 7. Artifact form accepted MD5 instead of SHA-256

**Issue:** The lab artifact form required MD5.

**Fix:** Record MD5 from the corresponding original artifact or recorded Sysmon hash field. Do not attempt to convert a SHA-256 digest into an MD5 digest.

**Step 1 – Calculate MD5 if the verified original file is available in approved evidence.**

```powershell
Get-FileHash -LiteralPath '<AUTHORIZED_ORIGINAL_FILE_PATH>' -Algorithm MD5
```

**Step 2 – Review hash fields recorded by Sysmon process creation.**

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';ID=1;StartTime=$start;EndTime=$end} | Where-Object {$_.Message -match 'MD5='} | Format-List TimeCreated,Id,Message
```

**Result:** Five recorded MD5 values were documented. SHA-256 was retained for integrity and stronger file identification; network and email indicators were categorized separately.

## 8. Incorrect file-type playbook response

**Issue:** The simulator initially marked Yes incorrect and accepted No.

**Fix:** Distinguish filename anomalies from verified file-type or content changes. Review the output of the file inventory in Section 2 and interpret it with corroborating evidence.

**Result:** The analyst subsequently reported **100% final simulator success**, with True Positive classification.

## 9. Evidence limitations and recovery

A claimed leak is not proof of exfiltration; local file/process records do not establish C2 sessions. An empty folder does not prove full recovery. Verify EDR containment status in the approved management console and verify secure off-host transfer independently. Preserve the four evidence artifacts and original raw exports privately.

## 10. Git branch not available in the Kali checkout

**Issue:** The checkout was on `main`; the new SOC220 layer was absent. Switching branches returned `invalid reference`. Fetching the explicit reference succeeded, but the tracking setup failed because the checkout only tracked `main`.

**Fix:** The following commands were successfully used during the PR review to add the specific branch and set up tracking. This is a historical fix; SOC220 is now merged into `main`.

```bash
git status --short
```

```bash
git fetch origin refs/heads/docs/soc220-big-head-ransomware:refs/remotes/origin/docs/soc220-big-head-ransomware
```

```bash
git remote set-branches --add origin docs/soc220-big-head-ransomware
```

```bash
git fetch origin
```

```bash
git switch --track origin/docs/soc220-big-head-ransomware
```

```bash
git branch --show-current
```

**Result:** The analyst successfully switched to the review branch. For the merged version, use the current `main` branch after confirming the working tree is clean.

## 11. Navigator mapping not updated

**Issue:** The earlier local checkout did not contain SOC220's individual layer.

**Fix:** Use the merged repository and regenerate the combined layer.

```bash
cd ~/apt-threat-hunting-public
```

```bash
git status --short
```

```bash
git switch main
```

```bash
git pull --ff-only
```

```bash
cd threat-hunt/proactive-threat-hunt-correlation
```

```bash
ls -lh soc-range/layers/soc220.json
```

```bash
python3 correlate_hunts.py --soc-cases
```

```bash
ls -lh navigator-layers/Combined_Threat_Hunts_and_SOC_Range.generated.json
```

**Result:** Python verified **13 investigations, 40 unique techniques, highest overlap of four**. The analyst's Navigator screenshot independently confirmed T1204.002 at 30. See the [correlation guide](../../threat-hunt/proactive-threat-hunt-correlation/README.md).

## 12. Automated GitHub review could not inspect screenshots

**Issue:** Copilot could not visually inspect the nine evidence screenshots and requested human review.

**Fix:** The exact publication copies were visually checked in an AI-assisted review; all 42 opaque mask rectangles and the absence of embedded PNG textual metadata were verified. The screenshot inventory records the results and publication hashes.

**Command – Compare checked-out publication-copy hashes with the documented manifest.**

```bash
cd ~/apt-threat-hunting-public/incident-response/soc220-big-head-ransomware/screenshots
```

```bash
sha256sum *_redacted.png
```

**Result:** Redaction verification was documented in the [evidence inventory](screenshots/README.md#publication-redaction-verification-january-1-2027-hst). The owner approved publication and PR #1 was merged.

[Return to the SOC220 incident report](incident-report.md).
