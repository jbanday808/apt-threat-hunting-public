# Start here: your first proactive threat hunt in Splunk

**Goal:** Use Splunk to answer a question before an alert tells you what to look for. By the end, you’ll know which logs you can see, how to match a test event to its original record, and what to write when the data can’t answer your question.

| What you have | Where to start |
| --- | --- |
| No Splunk login | Follow the [offline practice walkthrough](../../threat-hunt/soc-escalation/README.md). To build your own lab, use the [Splunk setup guide](beginner-splunk-lab.md). |
| Splunk access, but no logs or forwarder | Run [Step 1](#1-practice-without-setting-up-log-forwarding). It makes practice rows on the spot. |
| A personal Splunk lab with Windows or Linux logs | Run Steps 2–5. If a feed is missing, use the [forwarding runbook](../../troubleshooting/threat-hunt/APT29/troubleshooting-runbook.md). |
| One test phone and a personal Splunk lab | [Step 7: capture and import a phone DNS query](#7-optional-practice-capture-one-phone-dns-query-and-import-it). |
| Approved mobile or Zeek logs | Finish Step 6 before using the [campaign query desk](../../detection-engineering/APT29/queries/README.md#1-splunk-zeek-json). |

[Download the annotated SPL files](../../detection-engineering/APT29/queries/README.md#splunk-lab-and-practice-searches) if you prefer one search per file with a line-by-line explanation.

**What is SPL?** SPL (Search Processing Language) is Splunk's language for searching and summarizing security logs. For example, an analyst can count recorded sign-in events or search for a suspicious filename. The results depend on which records are available.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Before you start

1. Open **Splunk Web → Search & Reporting → Search**. Use **SPL**, not SPL2. Copy only what’s inside a code box. Paste **one** search at a time and click the green magnifying glass. Use **Statistics** for tables and **Events** to inspect an individual record.
2. Run these only in your own lab or against records you’re authorized to search. On a shared instance, replace **index=*** with your approved index name or an explicit list and apply any required device or sensor scope. Don’t browse or resolve campaign indicators; these searches read records Splunk already has.
3. The examples use **windows**, **sysmon**, and **linux** as index names. An **index** is a named collection. A **sourcetype** describes how a record is formatted; **source** identifies the file, channel, or input that supplied it. **LAB-WINDOWS** is a placeholder: use the exact **host** value Splunk shows in Step 3. Your counts, host names, times, and record IDs will differ.
4. A pipe (**|**) passes the current results to the next line. **stats** summarizes rows, **table** chooses columns, and **sort** puts rows in order. **_time** is the time assigned to the event; **_indextime** is when Splunk stored it. Time ranges in the SPL refer to event time unless marked **_index_**. Splunk may display dates in your account’s time zone. [Splunk time modifiers](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/time-format-variables-and-modifiers/time-modifiers).

## 1. Practice without setting up log forwarding

**Question:** If I pick one domain to review, can I separate matches from ordinary rows?

~~~spl
| makeresults count=3
| streamstats count AS row
| eval device=if(row=3,"PRACTICE-02","PRACTICE-01")
| eval dns_name=if(row=2,"review.example","ordinary.example")
| eval decision=if(dns_name="review.example","review","control")
| table row device dns_name decision
~~~

**What it does:** **makeresults** creates three temporary rows. The rest numbers and labels each row so you can see why one was selected. Nothing is indexed, and no domains are contacted. [Splunk makeresults reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/search-commands/makeresults).

**Pass:** Three rows. Row 2 says **review**; rows 1 and 3 say **control**. Add **| where decision="review"** at the end and run it again. You should get only row 2. Change the test comparison to **absent.example** and rerun with the filter; expect zero. This proves the comparison works on the invented rows. For a full practice decision and handoff, follow the [three fictional cases](beginner-hunt-and-jira.md#3-run-three-synthetic-cases-in-splunk).

## 2. Find out which logs you actually have

### 2A. List the last seven days of sources

~~~spl
| tstats count WHERE index=* earliest=-7d latest=now BY index sourcetype
| sort -count
~~~

**What it does:** Counts indexed events by index and source type for the last seven days.

**Read it:** **tstats** counts using indexed information; **BY** gives one row per index and sourcetype. **sort** puts the busiest rows first. The lab showed **74,119 events** across Windows, Sysmon and Linux syslog. Your counts do not need to match. [Screenshot 19](assets/defender/19_seven-day-source-inventory.png) · [Splunk tstats reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/search-commands/tstats).

**If empty:** Check the time range, index names and your access. On an approved personal lab, use this troubleshooting variant to see whether Splunk is only receiving its own system logs:

~~~spl
| tstats count AS events WHERE (index=* OR index=_internal) earliest=-7d latest=now BY index sourcetype
| sort -events
~~~

**What it does:** Repeats the seven-day inventory with Splunk’s internal data included where permitted.

**Only _internal?** Splunk can see its own activity. That doesn’t verify Windows, network, or mobile data.

### 2B. Look for likely DNS and web sources

~~~spl
index=* earliest=-24h latest=now
(sourcetype="*zeek*" OR source="*zeek*" OR sourcetype="*dns*" OR sourcetype="*proxy*" OR sourcetype="*web*")
| stats count AS events min(_time) AS first_seen max(_time) AS last_seen BY index sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort -events
~~~

**What it does:** Lists recently indexed network-related sources and their first and last recorded events.

**Read it:** Asterisks match parts of names. The table shows likely sources and the earliest and latest event seen in each group. If you know a collector uses Suricata or a DNS log file, add **OR sourcetype="*suricata*" OR source="*dns.log"** inside the parentheses. To narrow the search to a known index without relying on names, use **index=YOUR_LAB_INDEX earliest=-24h** as the first line, remove the entire parenthesized name filter, and keep the summary. The 24-hour filter used in the lab returned no matching source names. A feed may have an unexpected name, so compare this check with the full inventory.

### 2C. Open up the generic Linux syslog label

~~~spl
| tstats count WHERE index=linux sourcetype=syslog earliest=-7d latest=now BY source
| sort -count
~~~

**What it does:** Counts recent Linux syslog events by source to check what is available.

**Read it:** Group by the actual input or file name. The lab showed **493 events from one Linux system-log input**. A label or event count doesn’t tell you whether the records include mobile DNS. Ask the source owner or inspect an approved sample. [Screenshot 20](assets/defender/20_linux-syslog-source-check.png).

## 3. Prove Windows and Sysmon are delivering events

### 3A. Count recent Windows and Sysmon events

~~~spl
(index=windows OR index=sysmon) earliest=-10m latest=now
| stats count AS events latest(_time) AS latest_event BY index host source
| convert ctime(latest_event)
~~~

**What it does:** Counts recent Windows events and shows the latest time for each host and source.

**Read it:** The first line looks in either index. The second gives a count and most recent event for each device and log source. The last line makes the timestamp readable. The lab first showed **430 Windows events**, across Application, Security and System; Sysmon was verified separately. To repeat the earlier 15-minute version, change **-10m** to **-15m**. [Screenshot 17](assets/defender/17_windows-event-ingestion.png).

### 3B. Find a fresh Sysmon process event

On the Windows lab machine, open and close Notepad. Run this in Splunk, using the host name from Step 3A:

~~~spl
index=sysmon host="LAB-WINDOWS" earliest=-10m latest=now
| table _time host source EventCode
~~~

**What it does:** Shows recent Sysmon event rows so you can check the host and event IDs.

**Read it:** The lab showed **32 Sysmon records**, including process start (1) and process termination (5). An empty **EventCode** column can be a field extraction issue; open the actual event and look for **EventID**. To narrow to the test process, add **"notepad.exe"** to the first line and add **_raw** to the table only if needed in the private lab. [Screenshot 18](assets/defender/18_sysmon-event-ingestion.png) · [Microsoft Sysmon events](https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events).

### 3C. Check for late arrivals if the table is empty

~~~spl
(index=windows OR index=sysmon) earliest=1 latest=now _index_earliest=-15m _index_latest=now
| stats count AS events latest(_indextime) AS last_received BY host index source
| convert ctime(last_received)
~~~

**What it does:** Counts events received in the last 15 minutes using index time, even if their event timestamps are older.

**Read it:** This allows old event timestamps but only counts records Splunk indexed in the last 15 minutes. To check just after a forwarder restart, use **_index_earliest=-5m**. If results appear only here, older records may have arrived late; compare with a fresh native event before declaring the feed healthy. If both checks are empty, verify native logging, the target index, collection settings, and permissions in the [runbook](../../troubleshooting/threat-hunt/APT29/troubleshooting-runbook.md#5-receiver-works-but-windowssysmon-searches-return-zero).

**Optional receiver check:** A receiver can see a forwarder’s connection while receiving no usable events. The following search needs access to the receiver’s **_internal** logs. Replace the documentation address **192.0.2.20** with your own lab forwarder’s address:

~~~spl
index=_internal source=*metrics.log group=tcpin_connections sourceIp=192.0.2.20 earliest=-30m latest=now
| where fwdType="uf"
| stats count AS reports latest(_time) AS last_report BY sourceIp fwdType
| convert ctime(last_report)
~~~

**What it does:** Looks for recent receiver-side reports from the example Universal Forwarder address.

## 4. Match one known Windows DNS lookup from end to end

### 4A. Check existing DNS records

~~~spl
index=sysmon host="LAB-WINDOWS" EventCode=22 earliest=-24h latest=now
| stats count AS dns_events latest(_time) AS last_seen BY host
| convert ctime(last_seen)
~~~

**What it does:** Counts recent Sysmon DNS events on the example host and shows when the latest one appeared.

**Read it:** Sysmon Event ID 22 records a DNS query, meaning a device asked for the address of a name. A lookup alone does not show the user visited the site or that a connection succeeded. An empty table is a reason to test the feed, not a hunt conclusion.

### 4B. Run one harmless native test on Windows

Run this part in **PowerShell on the lab machine**, not Splunk. Use **example.com**, a documentation domain, never a real campaign indicator.

~~~powershell
$start = Get-Date
Resolve-DnsName example.com -Type A -DnsOnly
Start-Sleep -Seconds 5
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 22
  StartTime = $start
} | Where-Object { $_.Message -match 'example\.com' } |
  Select-Object TimeCreated, Id, RecordId
~~~

**What it does:** Makes one benign DNS query and checks the local Sysmon log for that specific test.

Write down the returned time and **RecordId**. The lab recorded **Event ID 22, record 213622**; yours will differ. If nothing appears, wait briefly and try reading the log again. If still empty, check **Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon → Operational**, make sure DNS logging is configured, and confirm you have permission to read that channel. [Screenshot 21](assets/defender/21_native-sysmon-dns-test.png).

### 4C. Match the native record in Splunk

~~~spl
index=sysmon host="LAB-WINDOWS" EventCode=22 earliest=-15m latest=now "example.com"
| rex field=_raw "<EventRecordID>(?<native_record_id>[0-9]+)</EventRecordID>"
| eval indexed_at=strftime(_indextime,"%Y-%m-%d %H:%M:%S %Z")
| table _time indexed_at host EventCode native_record_id
~~~

**What it does:** Finds the same DNS test in Splunk and displays its native record ID and index time for comparison.

**Read it:** **rex** pulls the record number out of the raw XML. The date formatting makes the arrival time readable. Match **device, channel, event ID, record ID and time** with the native event. To see the same raw evidence as the screenshot, run only the first line (the original used **-10m**), choose **Events**, and expand the row. If needed, add **source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"** only after confirming that exact source in your own lab. [Screenshot 22](assets/defender/22_splunk-sysmon-dns-match.png) · [Splunk rex reference](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.2/search-commands/rex).

- **Local record and matching Splunk record:** Windows DNS collection worked for this test device and time.
- **Local record, no Splunk result:** Widen the window, check the host name and index, and try the first line without **EventCode=22**. If you see the test in the raw XML, confirm that **EventID** is 22. If you still see nothing, check forwarding for the Sysmon channel.
- **Splunk row but blank record number:** Expand the original event. If it isn’t XML, use the record-number field your input supplies; don’t treat a blank field as a match.

## 5. Start a DNS baseline

A baseline describes what the test machine usually looks up. Start with the test still in place to check the search:

~~~spl
index=sysmon host="LAB-WINDOWS" EventCode=22 earliest=-24h latest=now
| rex field=_raw "QueryName[^>]*>(?<dns_name>[^<]+)"
| eval dns_name=lower(dns_name)
| where isnotnull(dns_name)
| stats count AS queries BY dns_name
| sort -queries
~~~

**What it does:** Extracts DNS names from raw Sysmon records and ranks them by query count.

**Read it:** Extract a domain from the lab’s XML, make letters lowercase, skip blanks, and count each name. The lab returned one **example.com** row. That verified extraction, but a single test doesn’t establish what’s normal. After a few ordinary lab sessions, change the filter to **| where isnotnull(dns_name) AND dns_name!="example.com"**. If all names are blank, inspect the format or use the existing **QueryName** field if available. Save as a private report only if useful; no alert is required.

## 6. Decide whether you can actually hunt the mobile campaign

For the historical coverage check in this lab, the research window was **October 10 through November 4, 2026 UTC**. The numbers in the query are exact UTC boundaries; the end is **November 5 at midnight UTC, exclusive**. Use your own approved dates for a different hunt.

~~~spl
| tstats count AS events min(_time) AS first_event_epoch max(_time) AS last_event_epoch
  WHERE index=* earliest=1791590400 latest=1793836800
  BY index sourcetype
| sort -events
~~~

**What it does:** Checks which indexed sources have data in the campaign’s fixed historical window.

**Read it:** This tells you whether records are available in a window. It doesn’t compare any indicators. An early and a late record don’t prove the feed ran continuously between them. The original historical search returned no rows. To inspect the trend from the same start through today, change **latest=1793836800** to **latest=now**; you can add **| where NOT match(index,"^_")** before sorting to hide internal indexes.

1. State the question: **Did an authorized, covered mobile device look up or contact a published Poisoned Source destination?**
2. Verify the right device, app, approved dates, and whether on-network and off-network traffic could reach your log source. Match a harmless handset DNS or web event against its indexed copy. Windows Sysmon and general Linux syslog don’t establish handset visibility.
3. **Stop if the source is missing.** Record **Local mobile exposure not assessed**. Name the missing source and what would let you continue. Do not say “no matches.”
4. **If coverage is verified:** Use the [Splunk Zeek coverage, match, and original-record searches](../../detection-engineering/APT29/queries/README.md#1-splunk-zeek-json) or the equivalent approved source workflow. Use only one campaign pack and search stored records without contacting any indicator. Compare a match with an independent record before escalating or reporting impact.
5. Write a handoff: **question | device group | source | UTC dates | test evidence | finding or gap | owner | next action**. Use the [Jira or plain-text case template](beginner-hunt-and-jira.md#5-copy-this-into-your-first-jira-case). Keep raw logs and private identifiers out of GitHub.

**What the lab established:** Windows and Sysmon reached Splunk. One known Windows DNS event matched by record ID. Linux syslog was present. The lab did not verify a continuous mobile source or campaign-window visibility. [Step 7](#7-optional-practice-capture-one-phone-dns-query-and-import-it) verifies a separate manual handset import, not local Poisoned Source exposure.

## 7. Optional practice: capture one phone DNS query and import it

**Goal:** Show that you can capture one known DNS event on your own phone, import a small copy into Splunk, and check exact-name matching. This is a controlled practice exercise, separate from the real campaign.

### 7A. Capture one harmless lookup

1. Use a phone you own or are authorized to test. Open PCAPdroid on Android and tap **Start**. It uses a local VPN for capture. Don't use it if it would replace a required work or always-on VPN. Leave TLS decryption and capture export off. [PCAPdroid quick start](https://emanuele-f.github.io/PCAPdroid/quick_start.html).
2. Open one harmless, approved page, note the time, and stop the capture. In **Connections**, open the corresponding row. Record only the app, first-seen time and time zone, query name, and protocol. A TLS hostname is different from a DNS query. Use a row that explicitly says **DNS** for this exercise; if there isn't one, don't treat a TLS row as DNS.
3. Give the phone a lab label, such as **galaxy-lab**. Leave out IP addresses, hardware identifiers and unrelated browsing. PCAPdroid's local VPN addresses are not the phone's Wi-Fi address.

**What happened in this lab:** A direct Splunk search of existing feeds found no verified phone DNS event. A short on-device capture then recorded one Samsung Internet DNS/UDP query for **example.com** at **11:21:09.099 a.m. Hawaiʻi time (21:21:09.099 UTC)** on December 12, 2026. The phone's local capture and Splunk's existing inputs were two different sources.

### 7B. Import and verify one record in Splunk

1. In Notepad or another plain-text editor, paste the header and one row. Use your own observed time and query. The example below is the sanitized lab record. In Notepad, choose **Save As → All files** and save as **galaxy_dns_test.csv**, not **galaxy_dns_test.csv.txt**.

~~~csv
event_time_utc,device_label,app,protocol,query,evidence_source
2026-12-12T21:21:09.099Z,galaxy-lab,Samsung Internet,DNS_UDP,example.com,pcapdroid_manual
~~~

2. In your private Splunk lab, open **Settings → Add Data → Upload** and select the CSV. Choose source type **csv**. On **Input Settings**, enter **galaxy-lab** as the constant host and choose an **Events** lab index named **mobile_lab** (create it if needed). Click **Review** and verify the file, host, source type, and index before **Submit**. [Splunk upload instructions](https://help.splunk.com/en/splunk-enterprise/get-data-in/get-started-with-getting-data-in/10.0/how-to-get-data-into-your-splunk-deployment/upload-data).
3. Open **Search & Reporting**, choose **All time**, and run this once. If you used a different lab index or filename, replace it in the first line.

~~~spl
index=mobile_lab source="galaxy_dns_test.csv" evidence_source="pcapdroid_manual"
| table _time event_time_utc host device_label app protocol query evidence_source
~~~

**What it does:** Lists the manually imported mobile DNS records with their original timestamp and source.

**Pass:** Exactly one row. Match the displayed event time, device label and queried name to the phone record. Splunk may display the time in your account's time zone. If no rows appear, run only the index and source filters first and look under **Events**. Check whether the file went into another index, or whether Splunk parsed the header as fields. If the same row appears twice, check for duplicate uploads before importing again. [Screenshot 23: verified manual import](assets/defender/23_galaxy-dns-manual-import.png).

### 7C. Test an exact hostname match

In the same search app, keep **All time** and run this comparison. It reads the one imported event and adds two fictional rows to the search results; it does not index the fictional rows or contact any domains.

~~~spl
index=mobile_lab source="galaxy_dns_test.csv" evidence_source="pcapdroid_manual"
| eval test_case="Galaxy import", row_order=1
| append [
    | makeresults count=2
    | streamstats count AS n
    | eval test_case=if(n=1,"Fictional exact match","Fictional lookalike"),
           query=if(n=1,"REVIEW.EXAMPLE.","not-review.example"),
           row_order=n+1
  ]
| eval normalized_query=lower(rtrim(trim(query),"."))
| eval result=if(normalized_query="review.example","MATCH","NO MATCH")
| sort 0 row_order
| table test_case query normalized_query result
~~~

**What it does:** Compares the imported DNS row with two fictional controls to verify exact-name matching.

| Row | Expected result | Why |
| --- | --- | --- |
| Galaxy import: **example.com** | **NO MATCH** | The known phone query is unrelated to the fictional hostname. |
| Fictional exact match: **REVIEW.EXAMPLE.** | **MATCH** | Lowercasing and removing the trailing dot gives **review.example**. |
| Fictional lookalike: **not-review.example** | **NO MATCH** | A similar-looking name is not the same hostname. |

**Pass:** Three rows, exactly one match. If only the two fictional rows appear, finish the import check in Step 7B. The lab reproduced all three expected results. [Screenshot 24: exact-match test](assets/defender/24_galaxy-dns-exact-match-test.png).

**Record the decision:** Controlled handset capture, manual Splunk import, and exact-hostname practice test passed. Continuous collection and historical Poisoned Source exposure **were not assessed**. Do not substitute this practice index for retained mobile DNS or web logs from the campaign window.

## 8. AndroSnitch coverage and SHA-256 practice

AndroSnitch is the Android payload described in the [Poisoned Source report](iocs/poisoned-source.md). Keep this check separate from the CaptiveCrunch identity hunt.

### 8A. Record the historical coverage decision

The December 12, 2026 HST review repeated the [coverage check in Step 6](#6-decide-whether-you-can-actually-hunt-the-mobile-campaign). Splunk returned no searchable events for **October 10 through November 4, 2026 UTC**. With the picker set to **All time**, this inventory showed that the oldest visible event was from December 6. The visible sources were Windows event logs, Sysmon, Linux syslog, and one manually imported phone CSV.

~~~spl
| tstats count AS events min(_time) AS first_seen max(_time) AS last_seen WHERE index=* BY index sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort -events
~~~

**What it does:** Inventories visible indexed sources and reports their earliest and latest event times.

[Screenshot 25: all-time source inventory](assets/defender/25_splunk-source-retention-inventory.png).

Read each row as one index and log type. First and last seen show the visible range, not continuous collection. In this lab, no separate router, DNS resolver, or mobile security records were available for the campaign window. Record **historical Android exposure not assessed**. Do not report “no AndroSnitch matches” because the required device data was unavailable.

### 8B. Verify hash matching with two synthetic rows

Open **Search & Reporting**, use **SPL**, and run the search below. It creates two temporary rows. The first is deliberately seeded with the published AndroSnitch SHA-256; the second has no hash. Neither row is indexed, and the search does not download or execute a sample.

~~~spl
| makeresults count=2
| streamstats count AS row
| eval target="387a7fb768db1350a9788d9704e7a72abe07152734e0ff026af72b417e36268c"
| eval sha256=if(row=1,target,""), evidence="SYNTHETIC"
| eval result=case(sha256=target,"EXACT MATCH",sha256="","NO HASH RECORDED")
| table row evidence sha256 result
~~~

**What it does:** Creates a synthetic exact-match row and a missing-checksum row to demonstrate why the results are different.

Line 1 creates two practice rows. Line 2 numbers them. Line 3 sets the published reference hash. Line 4 puts that hash on row 1 and labels both rows synthetic. Line 5 distinguishes an exact match from a missing hash. Line 6 shows the inputs and result.

**Verified result:** Row 1 returned **EXACT MATCH** and row 2 returned **NO HASH RECORDED**. A missing hash is not a non-match. This test validates the comparison for the two cases only; it does not establish file presence, execution, exposure, or a detection. For future hunts, verify that an authorized Android source is collected and retained, then trace one harmless lookup from the source to Splunk. New collection does not restore older records. See the [case disposition](../../templates/incident-report.md#december-12-follow-up-androsnitch-splunk-coverage).

[Screenshot 26: synthetic SHA-256 results](assets/defender/26_androsnitch-synthetic-sha256-test.png).

### 8C. Keep the Windows control separate

A benign PowerShell lookup of `example.com` generated one Sysmon Event ID 22 in Splunk. The [PowerShell control](assets/defender/27_powershell-benign-dns-control.png) and [cropped Splunk result](assets/defender/28_splunk-sysmon-dns-control.png) demonstrate Windows DNS ingestion only. They do not establish Android logging, file execution, or historical exposure.

## More SPL already in the repo

The searches above cover the lab and troubleshooting sequence. The [query desk](../../detection-engineering/APT29/queries/README.md) holds the reusable Zeek coverage, indicator comparison, and event-pivot SPL. The [cloud cross-checks](../../detection-engineering/APT29/queries/cloud-pivots-spl.md) and [Entra setup cross-check](setup-guide.md#4-run-the-splunk-cross-check-and-record-what-you-found) are for approved identity and mailbox records. Those need different data; the Windows DNS test did not validate them.
