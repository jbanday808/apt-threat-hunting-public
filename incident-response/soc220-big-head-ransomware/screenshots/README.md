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
