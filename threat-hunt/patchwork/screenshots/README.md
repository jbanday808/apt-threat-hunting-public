# Evidence figures: Patchwork / QuasarRAT
[Back to walkthrough](../README.md)

All 48 evidence screenshots were reviewed and sanitized. Private login names, hostname, SID and task IDs are masked. Original evidence remains private. Figure numbering follows actual filenames.

| Figure | Evidence |
|---:|---|
| 01 | [VirusTotal file identity and reputation: 45 of 68 engines flagged the sample.](01_quasarrat_virustotal_file_reputation.png) |
| 02 | [VirusTotal family label: Quasar/Qasar; vendor classification, not attribution.](02_virustotal_malware_family_detection.png) |
| 03 | [Crowdsourced Sigma and IDS results; third-party observations only.](03_virustotal_sigma_detections.png) |
| 04 | [Three high and three low IDS matches shown by VirusTotal.](04_virustotal_ids_detections.png) |
| 05 | [Kali external interface down and no IPv4 default route.](05_kali_network_isolation_verified.png) |
| 06 | [Archive member listing: one 3,279,200-byte Windows file.](06_quasarrat_archive_preservation.png) |
| 07 | [Archived member SHA-256 matches the published sample.](07_quasarrat_sha256_verification.png) |
| 08 | [File identifies 32-bit Windows GUI PE; six sections.](08_quasarrat_file_identification.png) |
| 09 | [Extracted 5,957 ASCII and 21 Unicode string lines.](09_quasarrat_static_string_extraction.png) |
| 10 | [Two selected installer-name string references.](10_quasarrat_static_indicator_review.png) |
| 11 | [Read-only working evidence and matching SHA-256.](11_quasarrat_read_only_evidence.png) |
| 12 | [All five static evidence files passed verification.](12_static_evidence_integrity.png) |
| 13 | [Ghidra import summary: x86 PE, metadata, matching hash and library warnings.](13_ghidra_sample_import.png) |
| 14 | [Entry point shown in Ghidra's decompiler (static view).](14_ghidra_entry_point.png) |
| 15 | [Memory map: headers and six sections.](15_ghidra_memory_map.png) |
| 16 | [Imported Windows libraries and functions.](16_ghidra_imported_libraries.png) |
| 17 | [83 defined strings, filtered to two installer references.](17_ghidra_defined_strings.png) |
| 18 | [Six identified function entries.](18_ghidra_function_inventory.png) |
| 19 | [Five static evidence files still verified after Ghidra review.](19_post_reverse_engineering_integrity.png) |
| 20 | [Created the combined exact-sample YARA rule.](20_quasarrat_combined_static_yara_rule.png) |
| 21 | [Sample matched two strings; the missing Go control could not be opened; Linux control did not match.](21_quasarrat_yara_validation.png) |
| 22 | [YARA rule checksum verified.](22_quasarrat_yara_rule_integrity.png) |
| 23 | [Windows external adapter absent; Sysmon64 running.](23_windows_monitoring_readiness.png) |
| 24 | [Defender protections enabled; retained Sysmon records and recent event types.](24_windows_security_logging_coverage.png) |
| 25 | [Noriben v2.0.4 found and help displayed.](25_noriben_monitoring_preparation.png) |
| 26 | [Windows initialization error; not proof that code did not run.](26_quasarrat_unsuccessful_launch_error.png) |
| 27 | [Noriben recorded initial process creation and a related CreateFile event.](27_noriben_quasarrat_execution_timeline.png) |
| 28 | [Earlier severe backdoor quarantine for BraveSetup.exe, before the monitored launch.](28_defender_backdoor_quarantined.png) |
| 29 | [BraveSetup.exe observed in the related folder; hash not independently verified.](29_quasarrat_secondary_file_present.png) |
| 30 | [Defender reported severe backdoor quarantine, BraveUpdate.exe and scheduled-task artifacts.](30_defender_backdoor_persistence_quarantined.png) |
| 31 | [Defender displayed Threat removed for the second detection.](31_defender_backdoor_persistence_removed.png) |
| 32 | [All 13 exported Windows evidence files verified before restore.](32_windows_forensic_evidence_integrity.png) |
| 33 | [Post-restore checks: three paths absent, no named task or active threats returned.](33_post_restore_vm_security_verification.png) |
| 34 | [Full-scan status timestamp; corresponding scan was interrupted, not completed.](34_defender_post_restore_full_scan.png) |
| 35 | [Intel explorer draft: SHA-256 and preliminary MITRE phases.](35_quasarrat_ioc_and_kill_chain.png) |
| 36 | [Draft validity, source, confidence, TLP and severity; C2 selection not verified.](36_quasarrat_ioc_metadata_and_severity.png) |
| 37 | [Indicator form reports no conflict; saved-object status not independently captured.](37_quasarrat_ioc_validation.png) |
| 38 | [Seven-day VM cloud coverage: five log types, 25,841 records, latest December 25.](38_defender_telemetry_coverage.png) |
| 39 | [SHA-256 file search: zero matches.](39_quasarrat_sha256_hunt.png) |
| 40 | [Three related process filenames: zero matches.](40_quasarrat_process_execution_hunt.png) |
| 41 | [Related file events: zero matches.](41_quasarrat_related_file_activity.png) |
| 42 | [BraveUpdate scheduled-task search: zero matches.](42_quasarrat_scheduled_task_hunt.png) |
| 43 | [BraveUpdate registry search: zero matches.](43_quasarrat_registry_persistence_hunt.png) |
| 44 | [Alert evidence search: zero matches.](44_quasarrat_defender_alert_hunt.png) |
| 45 | [Published SHA-1 file search: zero matches.](45_quasarrat_sha1_hunt.png) |
| 46 | [Full scan completed; 1,596,106 files scanned and zero threats found.](46_defender_full_scan_completed.png) |
| 47 | [Defender events 1000 and 1001 confirmed completion, with private identifiers redacted.](47_defender_full_scan_event_verification.png) |
| 48 | [Post-restore VMware baseline snapshot created; hostname masked.](48_winhunt01_verified_baseline_snapshot.png) |
