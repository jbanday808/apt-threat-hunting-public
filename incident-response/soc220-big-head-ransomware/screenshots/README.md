# SOC220 – Evidence Screenshot Inventory

[Incident report](../incident-report.md) · [Investigation commands](../investigation-commands.md)

Nine screenshots from the analyst's evidence folder are included as reviewed publication copies. Opaque redactions mask private identifiers, paths, ransom-note identifiers, live URLs and phishing content. Originals remain private. The image files are evidence illustrations, not raw forensic exports.

| Figure | Screenshot | Evidence description |
|---|---|---|
| 01 | [01_virustotal_malware_details_redacted.png](01_virustotal_malware_details_redacted.png) | VirusTotal reputation for the alert SHA-256: 55/69 vendors flagged the sample; Windows .NET executable. |
| 02 | [02_suspicious_files_and_ransom_notes_redacted.png](02_suspicious_files_and_ransom_notes_redacted.png) | PowerShell inventory showing repeated ransom-note naming patterns and encoded archive/executable filenames. |
| 03 | [03_big_head_encoded_filenames_redacted.png](03_big_head_encoded_filenames_redacted.png) | PowerShell inventory of extensionless, Base64-looking filenames (unrelated filenames and path identifiers masked). |
| 04 | [04_big_head_ransom_note_documentation_redacted.png](04_big_head_ransom_note_documentation_redacted.png) | Ransom note naming Big Head and claiming encryption and data leakage; claim alone does not independently establish impact. |
| 05 | [05_phishing_email_root_cause_redacted.png](05_phishing_email_root_cause_redacted.png) | Allowed phishing message and delivery time; sender, recipient, IP, lure body and URL masked. |
| 06 | [06_root_cause_windows_event_log_investigation_redacted.png](06_root_cause_windows_event_log_investigation_redacted.png) | Oldest available Sysmon/Security records and encoded download filenames with file metadata. |
| 07 | [07_big_head_log_management_scope_search_redacted.png](07_big_head_log_management_scope_search_redacted.png) | Log Management results showing three matching file-creation events; endpoint identifiers and paths masked. |
| 08 | [08_big_head_evidence_sha256_manifest_redacted.png](08_big_head_evidence_sha256_manifest_redacted.png) | Locally staged SHA-256 evidence manifest; does not establish secure off-host transfer. |
| 09 | [09_big_head_startup_eradication_redacted.png](09_big_head_startup_eradication_redacted.png) | Empty Startup folder after targeted remediation; does not establish endpoint-wide eradication. |

The Defender full scan was reported as in progress; its completed result is not included. No raw logs, malware samples or live malicious links are published.

## Publication redaction verification (January 1, 2027 HST)

The exact nine PNG files on the PR branch were opened and visually inspected in a second AI-assisted review. A byte-level check confirmed all nine are flattened, fully opaque RGB PNGs containing only standard image chunks (IHDR, IDAT and IEND); no embedded textual metadata, alpha channel or hidden layers were found. All 42 planned solid redaction rectangles were checked for uniform opaque fill. Figure 09 has no sensitive details requiring masking.

| Figure | Visible evidence verified | Privacy check |
|---|---|---|
| 01 | 55/69 vendor detections, alert hash, PE32/.NET file properties | Account area and opaque attachment identifier masked; public sample hashes retained. |
| 02 | Repeated README naming pattern and encoded malware/archive filenames | Victim-specific note suffixes, user directories and unrelated names masked. |
| 03 | Extensionless encoded filename pattern | Path and unrelated filename details obscured; only partial patterns retained. |
| 04 | Big Head name and unverified encryption/leakage claim | Victim ID, attacker contact and instructions masked. |
| 05 | Email subject, delivery date and allowed action | Sender, recipient, source address, message body and download URL masked. |
| 06 | Event IDs, timestamps and download file metadata | User paths and relevant command arguments masked. |
| 07 | Three file creation events in the lab | Source/destination IP addresses, raw log lines and target paths masked. |
| 08 | Four evidence SHA-256 entries | Evidence directory paths and victim-specific ransom-note filename suffix masked. |
| 09 | Empty Startup folder | Generic Windows folder navigation only; no user or device identifier visible. |

**Review outcome:** No readable credentials, private endpoint/user identifiers or live malicious URLs were identified in these exact publication copies during AI-assisted visual inspection. Captions were checked against the visible content; evidence limitations remain documented. This is not a substitute for a human publication approval. Repository owner: review the nine linked images before merging PR #1.

### Publication-file SHA-256 manifest

These hashes identify the redacted publication copies reviewed, not the original forensic artifacts. A changed hash requires a new review.

```text
0c615f2bc08142a361814398c8e5b25b0a53046bbd94cbf06b98ef4b2aca4e76  01_virustotal_malware_details_redacted.png
9b828f56cb6e298e04d48ed34793acea9dbb6f2bf51f70bd691244c53bb8e404  02_suspicious_files_and_ransom_notes_redacted.png
3f66e52a83fcc71182f1d3a9228e4e2ca87991de3fef01ef52b19a0f44725c93  03_big_head_encoded_filenames_redacted.png
f962c025f4f566e95cdc78cd13ee21969a855aecf3f69a411d9fb8ebd91a8a17  04_big_head_ransom_note_documentation_redacted.png
599e193a208522c6cdbf28fb5c55c6299e9d981b4009cb5be4329c02639eab6c  05_phishing_email_root_cause_redacted.png
ce2331e1f9cf7e9201b976106ac5fde2838436723d5d3143a2e303fdbaff6f2c  06_root_cause_windows_event_log_investigation_redacted.png
c92e91ede1c708698cbbaae0d684963d0e9a8b09ff0e0a040d83f123bba3499c  07_big_head_log_management_scope_search_redacted.png
6f9592ed230e6e9d7222b43e3b24c25e4601b78108a4896bae03ed00b9c8cd4e  08_big_head_evidence_sha256_manifest_redacted.png
b9f90e1322b049cf28e5c53a1b6390de60cb590982c122028d1f2bdc00c34ea0  09_big_head_startup_eradication_redacted.png
```
