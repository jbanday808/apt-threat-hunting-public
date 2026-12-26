# WannaCry fine-tuned SPL queries

[Detection engineering](../README.md) · [WannaCry walkthrough](../../../malware/wannacry/README.md)

**Purpose:** Five short, interview-ready defensive searches inspired by the completed Windows investigation. **These are follow-on SPL templates, not searches executed or validated in Splunk during this WannaCry lab.** Actual Windows findings came from PowerShell, Noriben and Sysmon.

**What is Splunk SPL?** SPL (Search Processing Language) is the language used to search, filter and summarize information in Splunk. For example, an analyst can ask Splunk to list recorded program launches involving a particular filename. Results depend on which security records were collected and the time period searched.

## Before running

- In Splunk, open Search & Reporting and choose your **authorized** lab host. Replace YOUR_LAB_HOST with the relevant hostname and confirm index and field names; examples follow the portfolio's index=sysmon and index=windows convention. Adapt EventCode to EventID if needed. Use the December 25, 2026 lab time range (08:00–09:00 HST / 18:00–19:00 UTC) when analyzing the preserved lab records, or the approved incident window.
- Confirm Sysmon and Defender logs are indexed and that Image, ImageLoaded, Hashes, CommandLine, ParentCommandLine and TargetFilename are extracted. Defender field names can vary. Expand the raw event when a displayed field is empty. Do not import or upload private logs solely to run these examples.
- Tune scope first: host, time, relevant event IDs, exact hashes and meaningful filenames. Do not classify empty results as proof of safety.

## SPL 01 – Validate Sysmon log coverage

**Purpose:** Check whether the necessary event types exist before interpreting a negative result.

[Query file](01_sysmon_log_coverage.spl)

~~~spl
index=sysmon host=YOUR_LAB_HOST (EventCode=1 OR EventCode=7 OR EventCode=11)
| stats count min(_time) AS first_seen max(_time) AS last_seen BY EventCode
| convert ctime(first_seen) ctime(last_seen)
~~~

**Line-by-line explanation:**

1. Searches only the authorized host and three relevant Sysmon event types.
2. Counts each event type and shows the earliest and latest recorded times.
3. Displays the timestamps in a readable format.

**Interpretation:** ID 1 = process creation; ID 7 = image load; ID 11 = file creation. An absent event type means coverage needs review. The lab's most recent retained ID 11 was November 8, not during the December 25 test.

## SPL 02 – Check the exact sample SHA-256

**Purpose:** Look for the known file fingerprint in process or image-load records.

[Query file](02_exact_sample_hash.spl)

~~~spl
index=sysmon host=YOUR_LAB_HOST (EventCode=1 OR EventCode=7)
| where match(coalesce(Hashes,_raw),"(?i)SHA256=6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53([^0-9a-f]|$)")
| table _time EventCode host Image ImageLoaded ParentImage Hashes
~~~

**Line-by-line explanation:**

1. Limits the search to process creation and image-load events.
2. Checks the recorded hash field, falling back to the raw record, for the exact SHA-256 value regardless of letter case.
3. Shows which process or loaded image was recorded, with the parent and hash.

**Interpretation:** A match is a strong evidence lead; validate the actual image and context. The equivalent PowerShell query returned no matching events during the reviewed hour; this SPL template was not executed in the lab.

## SPL 03 – Distinguish file transfer from execution

**Purpose:** Review which program actually started when the sample filename was mentioned.

[Query file](03_filename_process_context.spl)

~~~spl
index=sysmon host=YOUR_LAB_HOST EventCode=1 ("sghvvx2mz.exe" OR "mssecsvc.exe")
| table _time host Image ParentImage CommandLine ParentCommandLine
| sort 0 _time
~~~

**Line-by-line explanation:**

1. Finds process creation records containing either the local analysis filename or the WannaCry-associated filename.
2. Shows the actual program, parent process and both command lines.
3. Orders events chronologically to reconstruct a simple timeline.

**Interpretation:** The case contained four sample-name references from SCP/SSH transfer attempts, not four malware executions. Filename references alone are not evidence that the sample ran.

## SPL 04 – Review file-creation evidence

**Purpose:** Check whether the known filename or benign monitoring marker was recorded.

[Query file](04_file_creation_indicators.spl)

~~~spl
index=sysmon host=YOUR_LAB_HOST EventCode=11 ("sghvvx2mz.exe" OR "mssecsvc.exe" OR "training_marker02.txt")
| table _time host Image TargetFilename
| sort 0 _time
~~~

**Line-by-line explanation:**

1. Finds Sysmon file-creation events with the case filenames or harmless test marker.
2. Displays the process and the affected file path.
3. Orders the records to compare with the Noriben timeline.

**Interpretation:** Noriben recorded the benign marker; Sysmon returned no recent ID 11 events. Missing file-creation telemetry is a coverage limitation, not proof that a file was absent.

## SPL 05 – Review Defender alerts and actions

**Purpose:** Identify any existing Defender detection or response records related to WannaCry.

[Query file](05_defender_detection_response.spl)

~~~spl
index=windows host=YOUR_LAB_HOST source="*Defender*" (EventCode=1116 OR EventCode=1117) ("WannaCry" OR "WannaCrypt" OR "sghvvx2mz.exe" OR "mssecsvc.exe")
| table _time host EventCode ThreatName Path ActionName
| sort 0 _time
~~~

**Line-by-line explanation:**

1. Searches Defender detections and action records for the known family or filenames.
2. Displays the time, event type, detected threat, file and recorded action.
3. Places detection and response events in chronological order.

**Interpretation:** 1116 records detection; 1117 records an action, which may be allow or remediation. Verify the action before saying quarantined. In the lab, Get-MpThreatDetection returned no records; do not claim a Splunk result.

## Summary of Findings

| Search | Why it matters |
|---|---|
| 01: Log coverage | Confirm the evidence exists before drawing conclusions. |
| 02: Exact hash | Look for records associated with the specific file. |
| 03: Process context | Separate filename mentions from actual program activity. |
| 04: File creation | Check whether activity was recorded by Sysmon. |
| 05: Defender actions | Distinguish a detection alert from the response action. |

**Finding:** Five follow-on searches were prepared. They were not run in Splunk during the lab; the documented findings came from the Windows records.

## Interview-ready summary

“I first verified telemetry coverage, then searched for the exact sample hash, distinguished filename references from actual process creation, and checked file creation and Defender actions. In the lab, four Sysmon records were legitimate transfer processes and no exact sample hash was returned in the reviewed process/image-load records. I documented the file-creation coverage gap rather than claiming the malware was absent.”

## References

- [Splunk stats command](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.2/search-commands/stats)
- [Splunk convert command](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/convert)
- [Microsoft Sysmon events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Defender Antivirus event IDs](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
