# APT29 lab query quick reference

In Splunk, open **Search & Reporting** using **SPL**, not SPL2. In Sentinel, open **Logs** in your destination workspace. Copy only the query above the separator. Replace example host names, indexes and time windows with your approved lab values.

**What is SPL?** SPL (Search Processing Language) is Splunk's language for searching and summarizing security logs. For example, an analyst can count recorded sign-in events or search for a suspicious filename. The results depend on which records are available.

**What is KQL?** KQL (Kusto Query Language) is used to search and summarize data in Microsoft security tools. For example, an analyst can filter sign-in records to a particular time period and count them. A query only finds information present in the records being searched.

## Splunk SPL

| Query | Purpose |
| --- | --- |
| [01-practice-without-logs.spl](01-practice-without-logs.spl) | Make a three-row practice test |
| [02-seven-day-source-inventory.spl](02-seven-day-source-inventory.spl) | Inventory seven days of lab logs |
| [03-include-splunk-internal-inventory.spl](03-include-splunk-internal-inventory.spl) | Tell Splunk system logs from hunt data |
| [04-find-likely-network-sources.spl](04-find-likely-network-sources.spl) | Find likely Zeek, DNS, proxy or web feeds |
| [05-linux-syslog-source-check.spl](05-linux-syslog-source-check.spl) | Identify which input supplied Linux syslog |
| [06-windows-and-sysmon-ingestion.spl](06-windows-and-sysmon-ingestion.spl) | Check recent Windows and Sysmon delivery |
| [07-sysmon-process-event-check.spl](07-sysmon-process-event-check.spl) | Check for a fresh Sysmon process event |
| [08-forwarder-late-arrivals.spl](08-forwarder-late-arrivals.spl) | Check what Splunk received recently |
| [09-receiver-forwarder-metrics.spl](09-receiver-forwarder-metrics.spl) | Check whether a forwarder reached the receiver |
| [10-count-windows-dns-events.spl](10-count-windows-dns-events.spl) | Check whether Windows DNS queries are visible |
| [11-match-native-sysmon-dns-record.spl](11-match-native-sysmon-dns-record.spl) | Match the Windows DNS test by record ID |
| [12-windows-dns-baseline.spl](12-windows-dns-baseline.spl) | Count commonly requested Windows DNS names |
| [13-historical-campaign-coverage.spl](13-historical-campaign-coverage.spl) | Check retained logs for the campaign dates |
| [14-galaxy-dns-manual-import.spl](14-galaxy-dns-manual-import.spl) | Verify the imported Galaxy DNS test |
| [15-galaxy-dns-exact-match-test.spl](15-galaxy-dns-exact-match-test.spl) | Test an exact hostname match and a lookalike |
| [16-handset-test-source-triage.spl](16-handset-test-source-triage.spl) | Look for the handset test in current Splunk feeds |
| [17-open-raw-sysmon-dns-record.spl](17-open-raw-sysmon-dns-record.spl) | Open the raw Windows DNS event |
| [18-synthetic-dns-triage-and-handoff.spl](18-synthetic-dns-triage-and-handoff.spl) | Practice triage and a written handoff |

## Microsoft Sentinel KQL

| Query | Purpose |
| --- | --- |
| [19-count-entra-signin-records.kql](19-count-entra-signin-records.kql) | Count recent Entra sign-in records in Sentinel |
| [20-count-entra-audit-records.kql](20-count-entra-audit-records.kql) | Check directory audit coverage separately |
| [21-match-entra-signin-control.kql](21-match-entra-signin-control.kql) | Match a known sign-in to the original Entra record |

Use the [beginner Splunk walkthrough](../../../../threat-hunt/APT29/beginner-spl-walkthrough.md) or [Sentinel identity walkthrough](../../../../threat-hunt/APT29/beginner-sentinel-identity-lab.md) for setup and screenshots where available. The checks here are read-only. A synthetic pass, a manual upload, or a matching control event does not establish historical campaign coverage.
