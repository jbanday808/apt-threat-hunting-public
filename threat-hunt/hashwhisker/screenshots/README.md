# HashWhisker proactive threat hunt: evidence screenshots

[Back to the walkthrough](../README.md) · [Incident report](../../../incident-response/hashwhisker/incident-report.md)

These captures document a scoped defensive hunt. No exact process-start checksum match was found. The available records did not establish historical network activity, and the generic Kali process shown was not Ligolo. Figures keep their original sequence across the separate galleries. Open a figure to see the full-sized image.

**How to read the screenshots:** Each numbered figure documents a recorded step or result. For example, a successful log-matching screenshot shows that a specific record was found; it does not establish a broader incident. Public images are evidence references, not raw private records.

## Kali preparation

### Figure 1. YARA rule

Creates an exact-file YARA rule for the published sample.

<details>
<summary>View Figure 1</summary>

[![YARA rule](01_yara_rule.png)](01_yara_rule.png)

</details>

### Figure 2. Kali process candidate

The generic agent process was later identified as GeoClue, not Ligolo.

<details>
<summary>View Figure 2</summary>

[![Kali process candidate](02_kali_process_candidate.png)](02_kali_process_candidate.png)

</details>

## Splunk coverage and indicator searches

### Figure 41. Splunk Notepad++ control

A matching Sysmon Event 1 confirms one benign Notepad++ process-start event reached Splunk.

<details>
<summary>View Figure 41</summary>

[![Splunk Notepad++ control](41_splunk_notepad_control.png)](41_splunk_notepad_control.png)

</details>

### Figure 42. Splunk hash coverage

An interim search counted 1,210 process starts with SHA-256; it was not the final hunt count.

<details>
<summary>View Figure 42</summary>

[![Splunk hash coverage](42_splunk_hash_coverage.png)](42_splunk_hash_coverage.png)

</details>

### Figure 43. Splunk exact hash search

The exact published HashWhisker checksum returned no matching process-start events in this search.

<details>
<summary>View Figure 43</summary>

[![Splunk exact hash search](43_splunk_exact_hash_search.png)](43_splunk_exact_hash_search.png)

</details>

### Figure 44. Splunk network field check

No Sysmon Event 3 rows with a destination IP appeared in the selected search window.

<details>
<summary>View Figure 44</summary>

[![Splunk network field check](44_splunk_network_field_check.png)](44_splunk_network_field_check.png)

</details>

### Figure 45. Splunk indicator network search

The two published IP indicators returned no rows; missing Event 3 coverage limits the finding.

<details>
<summary>View Figure 45</summary>

[![Splunk indicator network search](45_splunk_indicator_network_search.png)](45_splunk_indicator_network_search.png)

</details>

### Figure 46. Splunk Event 3 coverage

Dropping the destination filter still returned zero Sysmon Event 3 records.

<details>
<summary>View Figure 46</summary>

[![Splunk Event 3 coverage](46_splunk_event3_coverage.png)](46_splunk_event3_coverage.png)

</details>

### Figure 47. Splunk Zeek inventory

The `zeek` index returned no events in the selected window; network activity was not assessed.

<details>
<summary>View Figure 47</summary>

[![Splunk Zeek inventory](47_splunk_zeek_inventory.png)](47_splunk_zeek_inventory.png)

</details>

## Public threat intelligence

### Figure 48. VirusTotal reported c2

VirusTotal showed 6 of 92 detections for the sample's reported HTTPS destination. This is external context, not local telemetry.

<details>
<summary>View Figure 48</summary>

[![VirusTotal reported c2](48_virustotal_reported_c2.png)](48_virustotal_reported_c2.png)

</details>

### Figure 49. VirusTotal open directory

VirusTotal showed 1 of 92 detections for the separate open-directory IP. This does not establish its use in the lab.

<details>
<summary>View Figure 49</summary>

[![VirusTotal open directory](49_virustotal_open_directory.png)](49_virustotal_open_directory.png)

</details>
