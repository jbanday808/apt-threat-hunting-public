# Incident report: njRAT lab hunt

[Back to the proactive hunt](README.md) · [Evidence index](evidence.md) · [Response and mitigation](incident-response.md)

| Field | Entry |
| --- | --- |
| Record type | Authorized defensive lab hunt; incident-report format |
| Hunt date | December 13, 2026 HST; Splunk checks on December 14 UTC |
| Scope | Static inspection of one sample in Kali and read-only searches of retained WINHUNT01 Sysmon records in Splunk |
| Disposition | No incident confirmed; no severity assigned |
| Impact and attribution | No local compromise attributed to the sample. Impact was not established. |

## Executive summary

Kali verified that the SHA-256 of `Stub.exe` matched the file MalwareBazaar labels njRAT. Static inspection identified a 22,528-byte PE32 .NET executable. A sample-derived YARA rule matched the file. The executable was not run in this exercise.

The exact hash did not match any of the **11,540** reviewed Sysmon process-start records; all contained a SHA-256. None of the **three** DNS query records matched the eight embedded hostnames. A separate benign test verified delivery of one Sysmon Event 3 from WINHUNT01 to Splunk. That control did not establish historical connection coverage.

## Evidence and timeline

| Order | Evidence | Supported conclusion |
| --- | --- | --- |
| 1 | [MalwareBazaar](assets/02_malwarebazaar_sample_metadata.png), [VirusTotal](assets/01_virustotal_sample_details.png), and [Kali file and hash output](assets/05_executable_type_and_sha256.png) | Same SHA-256 across the local file and public reports. Family name is vendor-reported. |
| 2 | [UTF-16 strings](assets/06_embedded_utf16_strings.png) and [historical URL reputation](assets/07_virustotal_url_reputation.png) | 16 URL strings across eight hostnames. VirusTotal flagged one URL in a historical report; the executable was not observed contacting it. |
| 3 | [YARA sample and control](assets/09_yara_sample_match_and_linux_control.png) | The rule matched the sample at eight string offsets and did not match the Linux control. That does not establish a Windows false-positive rate. |
| 4 | [Exact SHA-256 search](assets/10_splunk_sha256_hunt.png) and [DNS search](assets/11_splunk_dns_hostname_hunt.png) | No exact match within the retained records reviewed. No Event 3 rows appeared in the initial search. |
| 5 | [Benign Event 3 in Splunk](assets/14_splunk_event3_delivery_verified.png) | One later, known benign connection reached Splunk. Local and indexed records were correlated by record ID and process GUID. |

## Impact, response, and handoff

The investigation did not establish local malware execution, initial access, unauthorized persistence, command-and-control, or data loss. With no confirmed incident there was no incident root cause, and no isolation, eradication, or service recovery was performed. The benign connection was a telemetry control, not an incident.

**Next owner:** SOC / SIEM engineering. Record a fixed observation window and validate Event 3 collection and delivery over it. Test the YARA rule against known-good 32-bit Windows .NET files before expanding deployment. Escalate a future exact execution match or corroborated unauthorized activity under the [response playbook](incident-response.md).

Keep original event exports, unredacted screenshots, and any case custody records in the approved private evidence store. GitHub contains sanitized screenshots only.
