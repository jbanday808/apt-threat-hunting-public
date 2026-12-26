# Incident report: njRAT lab hunt

[Back to the proactive hunt](../../threat-hunt/njrat/README.md) · [Evidence index](../../malware/njrat-incident-response/evidence.md) · [Response and mitigation](incident-response.md)

**What is a TheHive-style incident report?** A structured report that records the evidence, findings, limitations and next steps. For example, an analyst can state whether a file was identified and whether execution was confirmed. The format does not establish use of a live TheHive system.

## Current TheHive-style IR summary (December 2026)

**Title:** njRAT proactive lab hunt: Static validation of `Stub.exe` and Windows telemetry review

**Disposition:** Scoped lab hunt complete. No incident confirmed. Historical network connection activity and local impact were not established. No incident severity was assigned.

**Summary:** On **December 13, 2026 HST (December 14 UTC for the Splunk checks)**, the **Cyber Threat Hunter** completed static inspection of `Stub.exe` in Kali. The local SHA-256 matched the file MalwareBazaar labels njRAT. The combined YARA rule matched the sample; the benign Linux control did not match. The sample was not executed. A read-only Splunk hunt on **the Windows lab VM** found **zero exact sample hash matches in 11,540 Sysmon Event 1 process-start records with SHA-256** and **zero exact hostname matches in three Sysmon Event 22 DNS records**.

**Lab update:** A separate benign PowerShell connection generated one Sysmon Event 3 that was matched between the Windows log and Splunk by record ID and process GUID. This verified delivery of that control event only and did not change the hunt disposition. See [Figure 13](#figure-13-raw-sysmon-event-3) and [Figure 14](#figure-14-sysmon-event-3-delivery-verified).

**Next action:** Verify Event 3 coverage over a fixed observation window and test the YARA rule against known-good 32-bit Windows .NET files before broader use. If an exact execution match or other corroborated unauthorized activity appears, preserve the source evidence and escalate under the response playbook.

**Closure decision:** Close the scoped lab hunt only. Do not declare the host clear, claim historical connection coverage, or assign an incident root cause. No containment, eradication, or recovery was performed.

[Full proactive hunt](../../threat-hunt/njrat/README.md) · [Incident response and mitigation](incident-response.md) · [MITRE ATT&CK mapping](../../malware/njrat-incident-response/mitre-attack.md) · [Figures 1–14](#evidence-screenshots)

## Case details

| Field | Entry |
| --- | --- |
| Record type | Authorized defensive lab hunt; incident-report format |
| Hunt date | December 13, 2026 HST; Splunk checks on December 14 UTC |
| Scope | Static inspection of one sample in Kali and read-only searches of Sysmon records retained in Splunk for the Windows lab VM |
| Disposition | No incident confirmed; no severity assigned |
| Impact and attribution | No local compromise attributed to the sample. Impact was not established. |

## Executive summary

Kali verified that the SHA-256 of `Stub.exe` matched the file MalwareBazaar labels njRAT. Static inspection identified a 22,528-byte PE32 .NET executable. A sample-derived YARA rule matched the file. The executable was not run in this exercise.

The exact hash did not match any of the **11,540** reviewed Sysmon process-start records; all contained a SHA-256. None of the **three** DNS query records matched the eight embedded hostnames. A separate benign test verified delivery of one Sysmon Event 3 from the Windows lab VM to Splunk. That control did not establish historical connection coverage.

## Evidence and timeline

**How to read the results:** What was found describes the verified evidence. What it means explains what the evidence supports and what remains uncertain.

| Order | Evidence reviewed | What it means |
| --- | --- | --- |
| 1 | [MalwareBazaar](../../malware/njrat-incident-response/assets/02_malwarebazaar_sample_metadata.png), [VirusTotal](../../malware/njrat-incident-response/assets/01_virustotal_sample_details.png), and [Kali file and hash output](../../malware/njrat-incident-response/assets/05_executable_type_and_sha256.png) | Same SHA-256 across the local file and public reports. Family name is vendor-reported. |
| 2 | [UTF-16 strings](../../malware/njrat-incident-response/assets/06_embedded_utf16_strings.png) and [historical URL reputation](../../malware/njrat-incident-response/assets/07_virustotal_url_reputation.png) | 16 URL strings across eight hostnames. VirusTotal flagged one URL in a historical report; the executable was not observed contacting it. |
| 3 | [YARA sample and control](../../malware/njrat-incident-response/assets/09_yara_sample_match_and_linux_control.png) | The rule matched the sample at eight string offsets and did not match the Linux control. That does not establish a Windows false-positive rate. |
| 4 | [Exact SHA-256 search](../../malware/njrat-incident-response/assets/10_splunk_sha256_hunt_redacted.png) and [DNS search](../../malware/njrat-incident-response/assets/11_splunk_dns_hostname_hunt_redacted.png) | No exact match within the retained records reviewed. No Event 3 rows appeared in the initial search. |
| 5 | [Benign Event 3 in Splunk](../../malware/njrat-incident-response/assets/14_splunk_event3_delivery_verified_redacted.png) | One later, known benign connection reached Splunk. Local and indexed records were correlated by record ID and process GUID. |

## Impact, response, and handoff

**What is Root Cause Analysis (RCA)?** RCA means establishing why a confirmed event occurred. For example, an analyst may compare the source of an unexpected file with the event that recorded its execution. No incident root cause was assigned here because the scoped hunt did not confirm an incident.

The investigation did not establish local malware execution, initial access, unauthorized persistence, command-and-control, or data loss. With no confirmed incident there was no incident root cause, and no isolation, eradication, or service recovery was performed. The benign connection was a telemetry control, not an incident.

**Next owner:** SOC / SIEM engineering. Record a fixed observation window and validate Event 3 collection and delivery over it. Test the YARA rule against known-good 32-bit Windows .NET files before expanding deployment. Escalate a future exact execution match or corroborated unauthorized activity under the [response playbook](incident-response.md).

Keep original event exports, unredacted screenshots, and any case custody records in the approved private evidence store. GitHub contains sanitized screenshots only.

## Evidence screenshots

The figures below are sanitized. Figures 10–14 omit the search bars and private lab identifiers. The original evidence remains private.

### Figure 1: VirusTotal file details

![VirusTotal file details](../../malware/njrat-incident-response/assets/01_virustotal_sample_details.png)

VirusTotal reported 51 of 69 vendor detections and identified a Windows .NET executable.

### Figure 2: MalwareBazaar sample identification

![MalwareBazaar sample identification](../../malware/njrat-incident-response/assets/02_malwarebazaar_sample_metadata.png)

MalwareBazaar labeled the file njRAT and listed the same SHA-256.

### Figure 3: Archive staged in Kali

![Archive staged in Kali](../../malware/njrat-incident-response/assets/03_archive_staged_in_kali.png)

The encrypted ZIP was moved and renamed without opening it.

### Figure 4: Encrypted archive fingerprint

![Encrypted archive fingerprint](../../malware/njrat-incident-response/assets/04_encrypted_archive_fingerprint.png)

Kali identified the AES-encrypted ZIP. Its SHA-256 is separate from the executable's hash.

### Figure 5: Local executable verification

![Local executable verification](../../malware/njrat-incident-response/assets/05_executable_type_and_sha256.png)

Kali confirmed a 22,528-byte PE32 .NET file with the published executable SHA-256.

### Figure 6: Embedded UTF-16 strings

![Embedded UTF-16 strings](../../malware/njrat-incident-response/assets/06_embedded_utf16_strings.png)

Static inspection found 16 URL strings across eight hostnames. No connection was demonstrated.

### Figure 7: Historical URL reputation

![Historical URL reputation](../../malware/njrat-incident-response/assets/07_virustotal_url_reputation.png)

VirusTotal reported 16 of 94 vendors flagging one embedded URL. This did not establish a local connection.

### Figure 8: Combined YARA rule

![Combined YARA rule](../../malware/njrat-incident-response/assets/08_combined_yara_rule_source.png)

The rule checks the PE format, .NET startup import, and hostname strings from both groups.

### Figure 9: YARA sample and control results

![YARA sample and control results](../../malware/njrat-incident-response/assets/09_yara_sample_match_and_linux_control.png)

The rule matched the sample at eight offsets. The Linux control did not match.

### Figure 10: Splunk exact-hash hunt

![Splunk exact-hash hunt](../../malware/njrat-incident-response/assets/10_splunk_sha256_hunt_redacted.png)

No exact match in 11,540 process-start records with SHA-256.

### Figure 11: Splunk DNS hostname hunt

![Splunk DNS hostname hunt](../../malware/njrat-incident-response/assets/11_splunk_dns_hostname_hunt_redacted.png)

No exact match in three DNS records. Historical connection activity was not assessed.

### Figure 12: Benign DNS event

![Benign DNS event](../../malware/njrat-incident-response/assets/12_splunk_benign_dns_event_redacted.png)

Splunk captured a controlled lookup of example.com. A lookup alone does not show a connection.

### Figure 13: Raw Sysmon Event 3

![Raw Sysmon Event 3](../../malware/njrat-incident-response/assets/13_splunk_event3_raw_record_redacted.png)

The sanitized raw record shows the known benign connection to the lab receiver.

### Figure 14: Sysmon Event 3 delivery verified

![Sysmon Event 3 delivery verified](../../malware/njrat-incident-response/assets/14_splunk_event3_delivery_verified_redacted.png)

The same benign record appeared in Splunk, confirming delivery for one controlled event.
