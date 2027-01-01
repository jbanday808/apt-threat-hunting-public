# SOC220 – Troubleshooting Errors and Fixes

[Incident report](incident-report.md) · [Investigation commands](investigation-commands.md) · [Evidence inventory](screenshots/README.md)

**What is troubleshooting?** Investigating an unexpected result while preserving the distinction between missing telemetry and negative findings.

## 1. No matching Sysmon or Security process events

**Issue:** Initial 03:00–04:00 queries returned no matches. Endpoint metadata showed activity around 06:18–06:25.

**Fix:** Checked event-log coverage and adjusted the investigation time window to the endpoint records. Use explicit source timestamps and timezone normalization.

**Result:** Sysmon Events 1, 11 and 15 corroborated acquisition, extraction, launch and follow-on file creation. The original empty query was not proof of no execution.

## 2. Unexpected file extensions

**Issue:** The .poop search returned no matches, but Base64-looking filenames were present.

**Fix:** Compare filename patterns, ransom-note evidence, recorded hashes and trusted published research. Do not infer encryption solely from the name.

**Result:** Family identification corroborated; independent content-encryption verification was unavailable. The simulator accepted No for its file-type identification question.

## 3. Automated ransomware categorization returned unknown

**Issue:** Two ID Ransomware attempts could not determine the family.

**Fix:** Use independently corroborated hash, ransom-note and endpoint evidence. Avoid uploading sensitive documents or live malware.

**Result:** Big Head family identified despite inconclusive automated categorization.

## 4. SHA-256 manifest file was locked

**Error:** Get-FileHash could not read SHA256.csv because it was being written.

**Cause:** The output manifest was included in its own Get-ChildItem input.

**Fix:**

```powershell
$hashes = Get-ChildItem -LiteralPath $evidence -File |
  Where-Object {$_.Name -ne 'SHA256.csv'} |
  Get-FileHash -Algorithm SHA256
$hashes | Export-Csv "$evidence\SHA256.csv" -NoTypeInformation
```

**Result:** The manifest was generated for four collected files. This establishes locally staged evidence hashes, not secure off-host transfer.

## 5. Identified Startup files were not all present

**Issue:** Initial inspection returned only one of three previously logged malicious files.

**Fix:** Verify exact paths and historical process/file records; use approved targeted remediation and recheck the directory.

**Result:** Subsequent screenshot showed the Startup folder empty. The result applies only to the inspected location; endpoint-wide eradication is not established.

## 6. No full scan history

**Issue:** FullScanStartTime and FullScanEndTime were blank, and FullScanAge displayed 4294967295.

**Fix:** Confirm Defender operating mode, protection status and evidence collection, then initiate an approved scan. Review completion and detections afterward.

**Result:** Full scan was started; its final result remains pending.

## 7. Artifact form accepted MD5 rather than SHA-256

**Issue:** The lab's hash artifact form required MD5.

**Fix:** Use the corresponding recorded MD5 values from the verified Sysmon events. Retain SHA-256 for exact file identification and evidence integrity where available.

**Result:** Five MD5 hashes were extracted and documented, with separate categories for email and network indicators.

## 8. Incorrect file-type playbook response

**Issue:** The simulator marked Yes incorrect and accepted No.

**Fix:** Separate filename anomalies, actual file-type identification criteria, and independent file-content verification. Document the grading outcome separately from observed evidence.

**Result:** The recorded overall simulator score was 86% (six of seven playbook questions correct), with True Positive classification correct.

## 9. Evidence limitations

A claimed leak is not proof of exfiltration. Local file/process records are not network C2 sessions. An empty folder does not prove full recovery. Secure off-host evidence transfer and successful isolation status must be independently verified.

[Return to the SOC220 incident report](incident-report.md).
