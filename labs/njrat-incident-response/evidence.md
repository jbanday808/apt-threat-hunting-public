# njRAT screenshot evidence

[Back to the proactive hunt](README.md) · [Incident report](incident-report.md)

These numbered copies are sanitized for the public repository. Original images and raw records stay private. The pictures document static inspection, a read-only hunt, and a separate benign connection; they do not document a confirmed incident.

| Screenshot | What it shows |
| --- | --- |
| [`01_virustotal_sample_details.png`](assets/01_virustotal_sample_details.png) | VirusTotal file reputation and PE metadata at capture. |
| [`02_malwarebazaar_sample_metadata.png`](assets/02_malwarebazaar_sample_metadata.png) | MalwareBazaar sample identity and reported family; download control removed. |
| [`03_archive_staged_in_kali.png`](assets/03_archive_staged_in_kali.png) | Encrypted archive staged in Kali without opening it. |
| [`04_encrypted_archive_fingerprint.png`](assets/04_encrypted_archive_fingerprint.png) | Encrypted archive classification and archive SHA-256; separate from the executable fingerprint. |
| [`05_executable_type_and_sha256.png`](assets/05_executable_type_and_sha256.png) | Local PE32 .NET identification, executable SHA-256, and byte count. |
| [`06_embedded_utf16_strings.png`](assets/06_embedded_utf16_strings.png) | Embedded UTF-16 URL strings; these do not prove a connection. |
| [`07_virustotal_url_reputation.png`](assets/07_virustotal_url_reputation.png) | Historical URL reputation for one embedded hostname; not observed network behavior. |
| [`08_combined_yara_rule_source.png`](assets/08_combined_yara_rule_source.png) | Source of the combined YARA rule that was tested in Kali. |
| [`09_yara_sample_match_and_linux_control.png`](assets/09_yara_sample_match_and_linux_control.png) | Combined rule match against the sample and the Linux negative control. |
| [`10_splunk_sha256_hunt.png`](assets/10_splunk_sha256_hunt.png) | Exact SHA-256 hunt: 11,540 process-start records, all with SHA-256, zero matches. |
| [`11_splunk_dns_hostname_hunt.png`](assets/11_splunk_dns_hostname_hunt.png) | Hostname hunt: three DNS records, zero matches; no Event 3 row in this initial search. |
| [`12_splunk_benign_dns_event.png`](assets/12_splunk_benign_dns_event.png) | Raw view of a benign DNS query, with private fields masked. |
| [`13_splunk_event3_raw_record.png`](assets/13_splunk_event3_raw_record.png) | Sanitized XML view of the benign, post-hunt Event 3 control. |
| [`14_splunk_event3_delivery_verified.png`](assets/14_splunk_event3_delivery_verified.png) | Summary view of the same Event 3 control; it is not a second connection. |
