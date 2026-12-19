# njRAT screenshot evidence

[Back to the proactive hunt](README.md) · [Incident report](incident-report.md) · [ATT&CK mapping](mitre-attack.md)

Figures 1–14 are sanitized copies. Each caption states what the screenshot supports. Originals and raw evidence stay private.

## Figure 1: VirusTotal executable details

![VirusTotal executable details](assets/01_virustotal_sample_details.png)

Shows the 51/69 file reputation tally, the sample name, and PE/.NET metadata at capture. This is third-party static evidence, not an execution result.

## Figure 2: MalwareBazaar sample identification

![MalwareBazaar sample identification](assets/02_malwarebazaar_sample_metadata.png)

Shows the published SHA-256, reported njRAT classification, and file size. The full SHA-256 is the cross-source identifier; a name or family tag alone is not enough.

## Figure 3: Encrypted ZIP staged in Kali

![Encrypted ZIP staged in Kali](assets/03_archive_staged_in_kali.png)

Shows the archive moved and renamed in the lab. Moving the ZIP did not open or execute the file.

## Figure 4: Encrypted archive fingerprint

![Encrypted archive fingerprint](assets/04_encrypted_archive_fingerprint.png)

Shows Kali identifying an AES-encrypted ZIP and displaying its SHA-256. The archive fingerprint is separate from the executable fingerprint.

## Figure 5: Executable format, size, and SHA-256 verified

![Executable format, size, and SHA-256 verified](assets/05_executable_type_and_sha256.png)

Shows Kali identifying the local sample as a 32-bit Windows .NET executable, 22,528 bytes. The executable's SHA-256 matches both public reports.

## Figure 6: Embedded UTF-16 hostname leads

![Embedded UTF-16 hostname leads](assets/06_embedded_utf16_strings.png)

Shows 16 HTTP and HTTPS URL strings representing eight unique hostnames. The strings do not establish a lookup, connection, or command-and-control.

## Figure 7: Historical VirusTotal URL reputation

![Historical VirusTotal URL reputation](assets/07_virustotal_url_reputation.png)

Shows 16/94 vendors flagging one URL from the strings scan in the December 9 UTC report. The report showed an error and no serving IP; do not treat it as proof of a connection from the lab host.

## Figure 8: Combined YARA rule source

![Combined YARA rule source](assets/08_combined_yara_rule_source.png)

Shows the rule built from PE structure, the .NET startup import, and Unicode hostname strings in two groups. At least one string from each group must be present. See the [line-by-line explanation](rules/README.md).

## Figure 9: YARA match and benign Linux control

![YARA match and benign Linux control](assets/09_yara_sample_match_and_linux_control.png)

Shows the combined rule matching the local sample at eight offsets and no match for the Linux control. This validates the sample test, not detection of the whole family or a Windows false-positive rate.

## Figure 10: Splunk exact-hash hunt

![Splunk exact-hash hunt](assets/10_splunk_sha256_hunt_redacted.png)

Shows zero exact matches in 11,540 retained Sysmon Event 1 process-start records. All 11,540 had extractable SHA-256 values.

## Figure 11: Splunk exact-hostname DNS hunt

![Splunk exact-hostname DNS hunt](assets/11_splunk_dns_hostname_hunt_redacted.png)

Shows zero matches across three Sysmon Event 22 DNS queries with query names. The initial search returned no Event 3 rows; historical connection activity was not assessed.

## Figure 12: Original benign DNS event in Splunk

![Original benign DNS event in Splunk](assets/12_splunk_benign_dns_event_redacted.png)

Shows a PowerShell lookup of `example.com` in a Sysmon Event 22 record. This confirms a benign lookup was captured; it does not show an HTTP visit.

## Figure 13: Benign Event 3 raw record in Splunk

![Benign Event 3 raw record in Splunk](assets/13_splunk_event3_raw_record_redacted.png)

Shows the raw Sysmon connection event used to corroborate the local record by record ID and process GUID. Internal addresses and account details are masked.

## Figure 14: Benign Event 3 delivery verified

![Benign Event 3 delivery verified](assets/14_splunk_event3_delivery_verified_redacted.png)

Shows the same record in a cleaner Splunk table. It verifies delivery for one controlled connection, not another connection, historical coverage, or njRAT execution.
