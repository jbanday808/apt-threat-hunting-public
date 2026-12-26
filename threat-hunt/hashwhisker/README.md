# Proactive threat hunt: HashWhisker

**What is proactive threat hunting?** Proactive threat hunting means actively searching security records for possible threats instead of waiting for an alert. For example, an analyst can review unusual sign-ins to determine whether an account may have been accessed without permission. Findings must be supported by evidence.

**What is SHA-256?** SHA-256 creates a digital fingerprint of a file. For example, an analyst can compare the fingerprint of a suspected file with a published value to check whether it is the same file. A matching fingerprint does not prove that file was executed.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Case overview

- **Goal:** Check whether existing telemetry shows the exact reported HashWhisker file or contact with reported infrastructure.
- **Setup:** Authorized Windows lab records in Splunk; published research; Zeek or other connection records if available.
- **What you did:** [Start with Step 1](#step-1-define-what-you-expect-to-see). Check coverage, search for the checksum, then look for relevant network evidence.
- **What you found:** No exact match in 1,844 SHA-256-bearing process starts. Network activity was not assessed. [Hunt report](../../incident-response/hashwhisker/incident-report.md)
- **What you’d do differently:** Verify usable network telemetry for the same endpoint and time window before drawing a network conclusion.

## Evidence screenshots

Every screenshot is placed beside the check it documents. [Open the complete figure index](screenshots/README.md).

[Repository home](../../README.md) · [Completed hunt report](../../incident-response/hashwhisker/incident-report.md) · [Exact-file YARA rule](../../detection-engineering/hashwhisker/rules/hashwhisker_exact.yar)

**Question:** Did the known HashWhisker Windows sample run on the lab endpoint, or do existing logs show contact with infrastructure named in the report?

**Recorded result:** Zero exact matches in 1,844 Windows process-start records with SHA-256. Network activity was not assessed because the checked sources did not provide usable connection records. No incident was confirmed.

**Time:** About 25–40 minutes if the tools and logs are already available.

## Threat Intelligence

Threat intelligence is information about a threat that helps an analyst decide what to look for and how to interpret a match. It gives you leads to check; it does not tell you what happened on your own computer.

**What the research reported:** Recorded Future’s Insikt Group describes HashWhisker as a Windows remote-access trojan. The checksum identifies one published file. The configured HTTPS server and the open-directory host serve different roles in that report.

| Published indicator | What it means |
| --- | --- |
| `fd03cd69a821f19b82f76f6f52cc2f3d13ec9714a6cf5699009644e74934c2cc` | SHA-256 of one reported Windows sample. |
| `38.60.203.112:443` | Configured command-and-control destination in the sample; not proof of live traffic. |
| `207.148.122.97` | Separate open-directory host where researchers found files. Do not label it the configured C2. |

<details>
<summary>Public threat intelligence for the two IPs (Figures 48–49)</summary>

**Figure 48.** VirusTotal showed 6 of 92 detections for the sample's reported HTTPS destination. This is external context, not local telemetry.

[![Figure 48: virustotal reported c2](screenshots/48_virustotal_reported_c2.png)](screenshots/48_virustotal_reported_c2.png)

**Figure 49.** VirusTotal showed 1 of 92 detections for the separate open-directory IP. This does not establish its use in the lab.

[![Figure 49: virustotal open directory](screenshots/49_virustotal_open_directory.png)](screenshots/49_virustotal_open_directory.png)

</details>

**How to use Figures 48–49:** VirusTotal provides a snapshot of public reputation, not a finding about this lab. Vendor counts can change. Location and network ownership do not establish who controlled an address. The lab did not contact either indicator. In the **Threat Hunt** below, validate leads against your own telemetry before drawing a conclusion.

## Tools used in the hunt

| Tool | What it does | How it supported this hunt |
|---|---|---|
| Splunk / SPL | Searches and summarizes collected logs. | Counted process starts with fingerprints and searched the exact published checksum. |
| Sysmon / PowerShell | Records Windows activity and retrieves local events. | Checked existing process and connection records; Event ID 3 was unavailable in scope. |
| Zeek | Produces readable connection, TLS and DNS logs. | Checked Splunk for Zeek coverage; no relevant records were available. |
| Kali Linux / YARA | Provides a defensive workspace and static file scanner. | Checked a harmless file with the checksum rule; reported sample was not scanned or run. |
| VirusTotal | Provides existing reputation information. | Checked two published IP addresses; did not establish contact. |
| Ligolo agent (investigative reference) | A network tunneling tool. | Investigated a generic process name; it was GeoClue, not verified Ligolo. |

**What is MITRE ATT&CK?** MITRE ATT&CK describes reported attacker behaviors. For example, a hunt may examine whether a recorded connection supports a reported technique. A mapping does not establish that the technique happened locally.

## Threat Hunt

**Proactive threat hunting** means looking for signs of a threat in existing logs or files without waiting for an alert. Start with a specific question and use the evidence to decide what you can confirm.

**Hypothesis** is an expectation you can test. A useful one says what you expect to see and where you’d look for it.

## Step 1. Define what you expect to see

**Hypothesis for this lab:** If the exact HashWhisker sample ran on the Windows lab computer and Sysmon captured its SHA-256, the published checksum should appear in a process-start record (Event 1). If the computer connected to either reported IP and a sensor recorded it, a connection log should show the destination.

Test execution and network contact separately. A search with usable records and no match is different from a search that had no usable records.

Write down an authorized Windows host, the fixed start and end times, the display time zone, and the indexes you can query. For the examples, replace `YOUR_LAB_HOST` with the actual Splunk `host` value. Use the same absolute time range throughout. Search approved logs only. Do not browse, ping, probe, or connect to a reported IP. No malware download, execution, or tunnel is needed.

## Step 2. Confirm you have Windows logs

In **Splunk → Search & Reporting**, choose the fixed range and run:

~~~spl
index=sysmon host="YOUR_LAB_HOST" EventCode IN (1,3,22)
| stats count BY EventCode
~~~

**What it does:** Counts process starts, network connections, and DNS events for the lab host so you can see which sources are available.

**Expected:** Event 1 is process creation, Event 3 is network connection, and Event 22 is DNS query. If a row is absent, that event type was not found with the current inputs and filters. Check a known event to confirm the index, host label, time zone, and whether the event ID field is `EventCode` or `EventID`. Event 3 is disabled by default and may be filtered. A missing row is not a negative indicator result.

### Check one known process event

Use an existing, benign process whose image name, PID and creation time you know. This test does not require running anything new.

~~~spl
index=sysmon host="YOUR_LAB_HOST" EventCode=1 Image="*notepad++.exe"
| table _time UtcTime Image ProcessId ProcessGuid Hashes
~~~

**What it does:** Finds the known Notepad++ control process and displays the identifiers and checksum used to validate process telemetry.

**Expected:** Compare host, image, start time and PID with your baseline. If using Volatility as a separate source, compare the PID and creation time; the Sysmon ProcessGuid belongs to the Sysmon record, not the memory output. Use UTC when comparing tools. A single match verifies one delivered event, not continuous logging.

**Evidence checkpoint: One known process-start record reached Splunk (Figure 41)**

**Figure 41.** A matching Sysmon Event 1 confirms one benign Notepad++ process-start event reached Splunk.

[![Figure 41: splunk notepad control](screenshots/41_splunk_notepad_control.png)](screenshots/41_splunk_notepad_control.png)

## Step 3. Count usable process starts

~~~spl
index=sysmon host="YOUR_LAB_HOST" EventCode=1 Hashes="*SHA256=*"
| stats count AS process_starts_with_sha256
~~~

**What it does:** Counts process-start events that have a SHA-256 field, establishing the population searched by exact checksum.

Write down the count and the fixed time range. These are records, not alerts. If zero, first verify field extraction and the source policy. Do not report an exact-checksum negative without usable records.

<details>
<summary>Splunk: Count process starts with SHA-256 (Figure 42)</summary>

**Figure 42.** An interim search counted 1,210 process starts with SHA-256; it was not the final hunt count.

[![Figure 42: splunk hash coverage](screenshots/42_splunk_hash_coverage.png)](screenshots/42_splunk_hash_coverage.png)

</details>

## Step 4. Search for the sample checksum

~~~spl
index=sysmon host="YOUR_LAB_HOST" EventCode=1 Hashes="*SHA256=fd03cd69a821f19b82f76f6f52cc2f3d13ec9714a6cf5699009644e74934c2cc*"
| table _time Image ParentImage ProcessGuid Hashes
~~~

**What it does:** Looks for the exact sample checksum in recorded process starts and displays the details of any match.

**Hit:** Open the original record and compare all 64 characters after `SHA256=`. Record the host, original timestamp, image, parent and ProcessGuid. An exact match in a process-start event supports that the known sample started; it does not prove data theft, persistence, or the entry path.

**No hits:** Write “0 exact matches in [count] process starts with SHA-256 during [window].” That conclusion covers only one published sample and the records reviewed.

**Evidence checkpoint: The pictured checksum search returned no matches (Figure 43)**

**Figure 43.** The exact published HashWhisker checksum returned no matching process-start events in this search.

[![Figure 43: splunk exact hash search](screenshots/43_splunk_exact_hash_search.png)](screenshots/43_splunk_exact_hash_search.png)

## Step 5. Check the reported IPs in existing connection logs

### 5A. Verify endpoint network coverage

~~~spl
index=sysmon host="YOUR_LAB_HOST" EventCode=3 DestinationIp=*
| stats count AS network_events_with_destination
~~~

**What it does:** Counts connection records that have a destination IP, checking whether the indicator search has data to use.

If zero, remove `DestinationIp=*` and check Event 3 again. If records appear, inspect one raw event for the destination field. If none appear, check the local **Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational**, filtering for Event 3 and the same time range. A missing or inaccessible source is a coverage gap, not proof of no traffic.

<details>
<summary>Splunk: Check Event 3 with and without a destination filter (Figures 44 and 46)</summary>

**Figure 44.** No Sysmon Event 3 rows with a destination IP appeared in the selected search window.

[![Figure 44: splunk network field check](screenshots/44_splunk_network_field_check.png)](screenshots/44_splunk_network_field_check.png)

**Figure 46.** Dropping the destination filter still returned zero Sysmon Event 3 records.

[![Figure 46: splunk event3 coverage](screenshots/46_splunk_event3_coverage.png)](screenshots/46_splunk_event3_coverage.png)

</details>

### 5B. Search the IPs only if the destination field is populated

~~~spl
index=sysmon host="YOUR_LAB_HOST" EventCode=3 DestinationIp IN ("38.60.203.112","207.148.122.97")
| table _time Image ProcessGuid DestinationIp DestinationPort Initiated
~~~

**What it does:** Searches recorded connections for the two reported IPs and shows the associated process and port.

A match on `38.60.203.112` at port 443 is consistent with the reported configuration. Confirm the process, direction, time and connection status independently. Treat the open-directory IP as its own lead. A connection alone does not identify the malware or prove any data transfer.

<details>
<summary>Splunk: Search for the two reported IPs (Figure 45)</summary>

**Figure 45.** The two published IP indicators returned no rows; missing Event 3 coverage limits the finding.

[![Figure 45: splunk indicator network search](screenshots/45_splunk_indicator_network_search.png)](screenshots/45_splunk_indicator_network_search.png)

</details>

### 5C. Check for Zeek or other approved network logs

~~~spl
index=* (sourcetype=*zeek* OR sourcetype=*bro* OR source="*conn.log*")
| stats count BY index sourcetype source
~~~

**What it does:** Looks for available Zeek connection data across accessible indexes and groups it by source.

If you find a connection-log source, use its actual index and sourcetype and confirm the sensor covers the endpoint's path. The example uses an index named `zeek` and an extracted field called `id.resp_h`; your field names may differ.

~~~spl
index=zeek source="*conn.log*" id.resp_h IN ("38.60.203.112","207.148.122.97")
| table _time uid id.orig_h id.resp_h id.resp_p conn_state
~~~

**What it does:** Searches saved Zeek connection logs for either reported destination IP without contacting either address.

Verify the originating computer and connection state. A shared NAT address alone does not identify one endpoint. For a TLS pivot, match the connection's `uid` in `ssl.log` on the same sensor. Use `dns.log` only if you have a name to check; the published configuration used a direct IP. A DNS query does not prove a connection, and ordinary TLS metadata does not disclose encrypted content. If Zeek isn't available, check an existing firewall or proxy log only if it covered the path and window.

<details>
<summary>Splunk: Check Zeek data availability (Figure 47)</summary>

**Figure 47.** The `zeek` index returned no events in the selected window; network activity was not assessed.

[![Figure 47: splunk zeek inventory](screenshots/47_splunk_zeek_inventory.png)](screenshots/47_splunk_zeek_inventory.png)

</details>

## Step 6. Pivot only when the evidence gives you a process

~~~spl
index=sysmon host="YOUR_LAB_HOST" ProcessGuid="PASTE_GUID" EventCode IN (1,3,22)
| sort 0 _time
| table _time EventCode Image ParentImage DestinationIp DestinationPort QueryName
~~~

**What it does:** Builds a timeline of recorded process, network, and DNS events for the chosen process identifier.

Copy the GUID from an original Sysmon event, including braces if present. Compare process creation, DNS and connections without assuming events that did not exist. No case hit means no malicious process pivot.

## Step 7. Optional: Validate the YARA rule on an approved file

Save [the rule](../../detection-engineering/hashwhisker/rules/hashwhisker_exact.yar) in a lab folder. On Kali, in that folder:

~~~bash
yara --version
~~~

**What it does:** Prints the installed YARA version to verify the tool is available.

This verifies YARA is available before you test.

~~~bash
yara hashwhisker_exact.yar /etc/os-release
~~~

**What it does:** Runs the exact-file YARA rule against a harmless Linux file as a negative control.

**Expected:** No match and no error on this harmless control. The rule checks file size and the SHA-256 of the whole file. Its author and version are labels, not match conditions. If you already have an authorized evidence copy, substitute its local path without executing it. Otherwise mark the real-sample check **not run**. A match identifies file presence, not execution, and cannot identify modified samples. The reported co-location with a modified Ligolo tool does not establish joint use or compromise of a Kali agent.

**Evidence checkpoint: The exact-file YARA rule (Figure 1)**

**Figure 1.** Creates an exact-file YARA rule for the published sample.

[![Figure 1: yara rule](screenshots/01_yara_rule.png)](screenshots/01_yara_rule.png)

### Separate Kali check: process identity

This check did not identify a Ligolo agent and is not evidence about the Windows host.

**Figure 2.** The generic agent process was later identified as GeoClue, not Ligolo.

[![Figure 2: kali process candidate](screenshots/02_kali_process_candidate.png)](screenshots/02_kali_process_candidate.png)

## Step 8. Write the decision and handoff

Use **Question → Evidence → Finding → Limits → Next action**. Record source, UTC window, exact counts, which checks returned no usable logs, and who should verify the gap. Preserve corroborated evidence and follow the approved incident-response process if you verify execution or unauthorized activity. Otherwise close the **scoped hunt** without calling the computer clean. For future coverage testing, use a harmless connection to an approved lab service, not either reported IP.

**MITRE ATT&CK:** [T1071.001 Web Protocols](https://attack.mitre.org/techniques/T1071/001/) is a reported capability, not a technique observed in this lab. A port, an IP reputation flag, or a TLS session alone does not establish command and control.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| The event count looks like hundreds of alerts. | The Splunk Events counter is records entering the search. A summary search can review many records and return one row. Use the match-only search to list just hits. |
| Count and checksum results use different dates. | Set an absolute time range and rerun both searches. Do not pair an All time result with a shorter denominator. |
| A known process exists locally but not in Splunk. | Confirm the host field, time zone, index and input/forwarding coverage. Preserve the local record and label central visibility unverified. |
| Event 3 or Zeek returned no data. | Separate collection from search filters. Inspect the local source or another authorized sensor if available. Otherwise mark network contact not assessed. |

## References

- [Recorded Future / Insikt Group: HashWhisker research](https://www.recordedfuture.com/research/hashwhisker-windows-rat-analysis)
- [VirusTotal: IP report documentation](https://docs.virustotal.com/reference/ip-info)
- [Splunk: Search Manual](https://help.splunk.com/en/splunk-enterprise/search/search-manual) · [Microsoft: Sysmon event IDs](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Zeek: Connection logs](https://docs.zeek.org/en/current/reference/logs/conn.html) · [YARA: Hash module](https://yara.readthedocs.io/en/stable/modules/hash.html)
- [MITRE ATT&CK: Web Protocols](https://attack.mitre.org/techniques/T1071/001/)
