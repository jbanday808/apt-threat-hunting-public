# SOC343 – Troubleshooting Errors and Fixes

[Incident report](incident-report.md) · [Investigation and remediation commands](investigation-commands.md) · [Redacted evidence](incident-report.md#evidence-screenshots-redacted)

**What is troubleshooting?** Investigating an unexpected result, identifying its cause, and correcting the issue without confusing missing evidence with a negative finding.

These entries describe the errors, corrections and evidence limitations encountered in the authorized WinRAR zero-day training scenario. Lab-specific identifiers are redacted.

## 1. Sysmon returned “No events were found”

**Error:** `NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand` during the initial Event ID 1 query.

**Cause:** The analyst had connected to the previous lab VM rather than the affected endpoint for SOC343. The Sysmon log was enabled and contained 3,385 records, but a wide log date range did not prove the relevant incident events were available.

**Fix:** Verify the endpoint in the HTB interface, safely terminate the previous training VM after preserving evidence, and connect to the assigned SOC343 endpoint. Confirm log coverage and repeat the read-only process and file-creation queries.

**Result:** The correct VM provided Sysmon Events 1 and 11 matching the suspicious archive activity. The original empty result was a connection mismatch, not a false-positive verdict.

## 2. Suspicious DLL was missing on the initial VM

**Unexpected result:** `Test-Path` returned `False` for the alert's DLL.

**Cause:** The initial query was run on the previous endpoint.

**Fix:** Reconnect to the correct training VM and verify the artifact using its metadata and SHA-256.

**Result:** The DLL was recovered at the correct location, measured 723,136 bytes and matched the alert's SHA-256. See [Figure 01](screenshots/01_endpoint_file_metadata_and_hash_redacted.png).

## 3. No Sysmon Event ID 7 (DLL-load) records

**Error:** `NoMatchingEventsFound` when requesting Event ID 7.

**Cause:** DLL-load telemetry was unavailable in the reviewed log. This does not prove that the DLL never loaded.

**Fix:** Review available native process-creation and registry-modification events, plus HTB Log Management. Preserve the absence of DLL-load telemetry as an evidence limitation.

**Result:** Events 1 and 13 established suspicious command execution and registry modification. Successful DLL loading remained unconfirmed. See [Figures 09–10](incident-report.md#evidence-screenshots-redacted).

## 4. Reported PDF hash conflicted with the archive hash

**Issue:** Log Management attached the RAR archive's verified SHA-256 to the apparent résumé PDF file-creation record.

**Fix:** Compare each recovered artifact's independently calculated hash and file size with its matching reputation record. Do not assign the archive's verdict to the PDF without separate verification.

**Result:** Three malicious artifacts were independently verified. The PDF's own hash and reputation remained unestablished. See [Figure 12](screenshots/12_resume_file_creation_log_redacted.png).

## 5. Defender scan failed: HRESULT 0x80070002

**Error:** `Start-MpScan : Errors were encountered when attempted to scan your device.` The error code was `HRESULT 0x80070002`.

**Cause:** The original DLL location was no longer present when the scan was attempted. Defender was enabled, but real-time protection was disabled.

**Fix:** Recheck the confirmed file locations and review recorded Defender threat detections.

```powershell
Test-Path -LiteralPath $file
Test-Path -LiteralPath $shortcut
Test-Path -LiteralPath $archive
```

```powershell
Get-MpThreatDetection | Format-List InitialDetectionTime,ThreatID,ActionSuccess,Resources
```

**Result:** The DLL path was absent; the shortcut and archive remained. No automated quarantine result was recorded. The shortcut scan completed without an error but did not remove the file.

## 6. Targeted eradication was not initially complete

**Issue:** The malicious archive and Startup shortcut remained on the contained endpoint, and a suspicious registry value persisted.

**Fix:** Preserve collected evidence and use the [documented lab-specific remediation workflow](investigation-commands.md#targeted-eradication-and-verification) to remove the confirmed artifacts and clear the individually verified malicious registry value. Do not delete an entire registry branch or change unrelated system files.

**Result:** The archive and shortcut were removed; their paths and the original DLL path returned False. The Temp search returned no matching files. The registry query returned `(value not set)` after remediation. Full endpoint recovery remained pending. See [Figures 16–17](incident-report.md#evidence-screenshots-redacted).

## 7. IOC input required MD5 rather than SHA-256

**Issue:** The playbook's artifact field required MD5 hashes rather than the SHA-256 identifiers used in the forensic report.

**Fix:** Locate an existing reputation report by the verified SHA-256, confirm its file identity, then copy the MD5 from the corresponding basic properties. Never substitute another executable's MD5.

**Result:** The retained VirusTotal screenshots show the relevant MD5 and SHA-256 values for all three artifacts. Both hash types are useful for defensive IOC matching; SHA-256 is preferred for integrity verification where available.

## 8. Incorrect execution-technique selection

**Error:** The simulator rejected **Exploitation for Client Execution** as its expected answer.

**Cause:** The vulnerability describes the software weakness, but the playbook asked for the observed user action that initiated execution.

**Fix:** Select **User Execution (T1204.002 – Malicious File)** in accordance with the observed archive opening and simulator feedback.

**Result:** The reopened case recorded the corrected answer, with 100% success and score 40.

## 9. Local OS events were not C2 network connections

**Issue:** Log Management displayed the same private source and destination IP for local Sysmon events. These records could be mistaken for network connections.

**Fix:** Distinguish process/file/registry telemetry from actual network-connection records. Only establish external C2 access when a recorded connection matches a validated indicator.

**Result:** The playbook accepted Not Accessed; external C2 communication was not independently confirmed in the reviewed evidence.

## 10. Timestamp discrepancies and later events

**Issue:** Alert dispatch and file-creation timestamps used different display contexts. Related process references appeared in June 2026 and January 2027 UTC as well as August 2025.

**Fix:** Verify the VM's time zone, normalize the original incident timeline to UTC, and keep later evidence distinct from the incident window unless correlation independently supports a causal relationship.

**Result:** The original timeline was reconstructed for August 15, 2025. Later activity and original email sender/delivery details remained limitations.

[Return to the SOC343 incident report](incident-report.md).
