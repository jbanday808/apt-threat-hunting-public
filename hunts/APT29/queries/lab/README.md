# APT29 lab queries: quick interview reference

Start with four questions: **What was I checking? Which log did I use? What did I verify? What could I not conclude?**

In Splunk, open **Search & Reporting** using **SPL**, not SPL2. In Sentinel, open **Logs** in your destination workspace. Copy only the query above the separator. Replace example host names, indexes and time windows with your approved lab values.

## Splunk SPL

| Query | What to say |
| --- | --- |
| [01-practice-without-logs.spl](01-practice-without-logs.spl) | I test the logic with a known answer before searching real logs. |
| [02-seven-day-source-inventory.spl](02-seven-day-source-inventory.spl) | I inventory available logs before picking a hunt query. |
| [03-include-splunk-internal-inventory.spl](03-include-splunk-internal-inventory.spl) | I separate Splunk health logs from the data I need for a hunt. |
| [04-find-likely-network-sources.spl](04-find-likely-network-sources.spl) | I use names to find likely feeds, then inspect a sample event. |
| [05-linux-syslog-source-check.spl](05-linux-syslog-source-check.spl) | I check what is behind a generic syslog label. |
| [06-windows-and-sysmon-ingestion.spl](06-windows-and-sysmon-ingestion.spl) | I look for events in Splunk, not just a green forwarder status. |
| [07-sysmon-process-event-check.spl](07-sysmon-process-event-check.spl) | I generate a known process event and check it reached Splunk. |
| [08-forwarder-late-arrivals.spl](08-forwarder-late-arrivals.spl) | I separate when events happened from when Splunk received them. |
| [09-receiver-forwarder-metrics.spl](09-receiver-forwarder-metrics.spl) | I check receiver activity, then verify actual log delivery. |
| [10-count-windows-dns-events.spl](10-count-windows-dns-events.spl) | I check Windows DNS collection before interpreting an empty hunt. |
| [11-match-native-sysmon-dns-record.spl](11-match-native-sysmon-dns-record.spl) | I match the indexed event to the original by record ID and time. |
| [12-windows-dns-baseline.spl](12-windows-dns-baseline.spl) | I validate the DNS field before deciding what normal looks like. |
| [13-historical-campaign-coverage.spl](13-historical-campaign-coverage.spl) | I check retention and device coverage before comparing indicators. |
| [14-galaxy-dns-manual-import.spl](14-galaxy-dns-manual-import.spl) | I checked that the manually imported row matched the original phone capture. |
| [15-galaxy-dns-exact-match-test.spl](15-galaxy-dns-exact-match-test.spl) | I test an exact hit, a lookalike, and a normal event before trusting the comparison. |
| [16-handset-test-source-triage.spl](16-handset-test-source-triage.spl) | I check which feed saw the test and tie it to the device. |
| [17-open-raw-sysmon-dns-record.spl](17-open-raw-sysmon-dns-record.spl) | I read the original event before trusting an extracted field. |
| [18-synthetic-dns-triage-and-handoff.spl](18-synthetic-dns-triage-and-handoff.spl) | I close expected activity, keep gaps open, and escalate corroborated leads. |

## Microsoft Sentinel KQL

| Query | What to say |
| --- | --- |
| [19-count-entra-signin-records.kql](19-count-entra-signin-records.kql) | I check whether Sentinel has sign-in records before running a hunt. |
| [20-count-entra-audit-records.kql](20-count-entra-audit-records.kql) | I check directory audit coverage separately from sign-in coverage. |
| [21-match-entra-signin-control.kql](21-match-entra-signin-control.kql) | I match a known sign-in in Entra and Sentinel before trusting the feed. |

Use the [beginner Splunk walkthrough](../../beginner-spl-walkthrough.md) or [Sentinel identity walkthrough](../../beginner-sentinel-identity-lab.md) for setup and screenshots where available. The checks here are read-only. A synthetic pass, a manual upload, or a matching control event does not establish historical campaign coverage.
