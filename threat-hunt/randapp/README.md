# RandApp / DotNetAgent: Proactive Threat Hunt

[Threat Hunt index](../README.md) · [Iru campaign report, December 17, 2026](https://www.iru.com/blog/randapp-iranian-espionage-campaign)

**Goal:** Determine whether an authorized device only looked up or contacted a fake meeting or news site, or also shows signs that a backdoor ran. Iru assesses an Iranian state link with **moderate confidence**; it does not name a confirmed APT group. This is a hunt guide, not a report of results.

**Looking for the offline PCAP screenshots?** See the [MacFinger / DownTheDRAIN lab](../macfinger-down-the-drain/README.md) and its [screenshots folder](../macfinger-down-the-drain/screenshots/). That capture is a separate practice case, not evidence for RandApp.

**What is proactive threat hunting?** Proactive threat hunting means actively searching security records for possible threats instead of waiting for an alert. For example, an analyst can review unusual sign-ins to determine whether an account may have been accessed without permission. Findings must be supported by evidence.

**What is an Indicator of Compromise (IOC)?** An IOC is a piece of information that may be associated with a threat, such as a filename, digital fingerprint, domain name or IP address. For example, an analyst may compare recorded network activity with a published suspicious domain. A match is a lead to investigate, not proof of infection.

**What is a backdoor?** A backdoor is a program or feature that may allow unauthorized access to a computer. For example, an analyst may investigate whether a suspicious program created an unexpected connection. Contact with a reported website alone does not establish that a backdoor ran.

## Tools and software for the planned hunt

| Tool | What it does | Role in this guide |
|---|---|---|
| Public research / VirusTotal | Provide reported threat indicators and existing reputation information. | Use published leads to guide an approved search. |
| Zeek / Sysmon / Windows event logs | Record network and selected Windows activity. | Review existing domain lookups, connections and device events where logged. |
| Splunk / SPL | Searches available indexed logs. | Use the example searches only where the required logs are available. |

## Step 1: Set up and confirm you have logs

**Hypothesis:** If a user followed the fake verification instructions, the same device may show a campaign-domain hit followed by a suspicious file, process, or automatic-start entry.

Use Splunk **Search & Reporting** with your approved lab data. Set the time picker to **December 1, 2026 through the time of the hunt** as a starting point, and write down the UTC bounds. If you have older records, extend back to July 5, the first delivery date reported by Iru.

~~~spl
| tstats count min(_time) AS first_event max(_time) AS last_event
  WHERE (index=zeek OR index=sysmon OR index=windows)
  BY index sourcetype
| convert ctime(first_event) ctime(last_event)
~~~

**What it does:** Counts events by log type and shows the first and last events returned in your Splunk display timezone. These timestamps do not prove uninterrupted collection. Open a known-safe event to confirm each source and check its field names. These are the indexes used in earlier lab guides; an earlier check returned **zero Zeek events in its window**, so recheck coverage. If Zeek is empty, try the Sysmon DNS search below. If you have no macOS logs, record **Mac not assessed**. Never open the reported sites or run a sample to validate the hunt.

## Step 2: Search for exact domain matches

The Atlantic Council and CBS News lookalikes are reported lure sites. The two other domain names in the search are reported command-and-control servers. The names are written normally inside SPL for searching saved logs only. See Iru's Network indicator table for additional fallback domains to include in a broader pass.

~~~spl
(index=zeek (query=* OR server_name=*))
OR (index=sysmon EventCode=22 QueryName=*)
| eval domain=replace(lower(coalesce(query,server_name,QueryName)), "[.]$", "")
| where domain IN ("atlanticcouncil.co","meet.atlanticcouncil.co","meet.atlanticcouncil.live","cbsnews.date","politicsurvey.com","politicrand.org")
| table _time index source host uid domain id.orig_h id.resp_h rcode_name established Image ProcessGuid
| sort 0 _time
~~~

**What it does:** Checks Zeek DNS/TLS and Windows Sysmon DNS, removes a trailing dot, and keeps exact hostname matches. If expected fields are blank, inspect the raw event and adjust field names before interpreting zero hits. In Zeek, use the source IP and the same sensor's TLS and connection records; Splunk's Zeek *host* may be the sensor, not the client. In Sysmon, use the host and process GUID. A DNS query is not an allowed connection, and a TLS handshake is not proof that anything ran. If you have a proxy log, check the action to see whether it allowed or blocked the request.

### VirusTotal reference screenshots

These snapshots were supplied on December 21, 2026 HST. Vendor counts and DNS records can change. These are reputation references, not logs from the lab or evidence of a compromise. Browser and account details were cropped out.

**Figure 01. Atlantic Council lookalike:** `atlanticcouncil[.]co` had **8/92** vendor flags.

![VirusTotal domain report showing eight of 92 vendor flags](screenshots/01_virustotal_atlanticcouncil_domain.png)

**Figure 02. Meeting subdomain:** `meet.atlanticcouncil[.]co` had **13/92** vendor flags. VirusTotal listed `77.239.120[.]155` in its DNS records.

![VirusTotal meeting subdomain report showing 13 of 92 vendor flags and a DNS record](screenshots/02_virustotal_meeting_subdomain.png)

**Figure 03. Related IP address:** `77.239.120[.]155` had **7/92** vendor flags. An IP match alone is a lead; confirm the hostname and time in your own logs.

![VirusTotal IP report showing seven of 92 vendor flags](screenshots/03_virustotal_meeting_ip.png)

**Figure 04. CBS News lookalike:** `cbsnews[.]date` had **13/92** vendor flags.

![VirusTotal CBS News lookalike report showing 13 of 92 vendor flags](screenshots/04_virustotal_cbsnews_domain.png)

**Figure 05. Reported July control domain:** `politicrand[.]org` had **11/92** vendor flags.

![VirusTotal report for the July control domain showing 11 of 92 vendor flags](screenshots/05_virustotal_politicrand_domain.png)

## Step 3: Check the device for signs of execution

Start with the same device and **30 minutes before and after** the first hit. Expand if needed. Also search the full approved window for the distinctive files below, even if the network search is empty.

**Windows:** Replace LAB-HOST with the host value from your logs. Searches use existing data only.

~~~spl
index=sysmon host="LAB-HOST"
((EventCode=1 Image="*DataExchangeHost.exe") OR
 (EventCode=11 TargetFilename="*umpdc.dll") OR
 (EventCode=7 ImageLoaded="*umpdc.dll"))
| table _time EventCode host Image ImageLoaded TargetFilename ProcessGuid
| sort 0 _time
~~~

**What it does:** Shows the process start (1), file creation (11), and DLL load (7), if collected. A copy of the legitimate executable in ProgramData beside the reported DLL is more useful than the filename alone. Check whether the **Check System Updates** task points to that copy using your Task Scheduler logs or approved task inventory. If Event 7 is available, use the same host and ProcessGuid to verify that the process loaded the DLL. Iru reported a five-minute task interval but did **not** confirm DLL sideloading. [Microsoft Sysmon reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#events)

**macOS:** In approved endpoint logs or file inventory, look for the two paths below. Check whether the file was present, whether the LaunchAgent was registered, and whether a related process ran. Record each separately.

~~~text
~/Library/LaunchAgents/com.updatechecker.myrandapp.plist
~/Library/Application Support/updatecheckerApp/myrandapp
~~~

Search the file SHA-256 field, if collected, for the reported December Apple silicon slice:

~~~text
8a21ce8b7448f7fae8e1a4122b581d1c0f91952f32c3c83a313fe9123b139930
~~~

**What it proves:** An exact match identifies that specific file content, not execution. The whole universal file has a different checksum. The reported 300-second LaunchAgent interval and 60–120-second polling delay are different behaviors; timing alone isn't a match.

**Figure 06. RandApp Apple silicon file:** VirusTotal showed **28/63** vendor flags for the exact checksum above and identified it as a 64-bit ARM Mach-O file.

![VirusTotal RandApp file report showing 28 of 63 vendor flags and macOS ARM file details](screenshots/06_virustotal_randapp_arm64.png)

## Step 4: Record what you found

| Evidence | Write down |
| --- | --- |
| DNS only | Name queried; contact and execution not verified. |
| Proxy or TLS evidence | Connection allowed, blocked, or outcome unknown; execution not verified. |
| File present | Record the path/checksum; check for a process start or verified DLL load. |
| Corroborated execution or persistence | Escalate as suspected compromise and preserve evidence. |
| No hits | No matches in the reviewed records. List gaps in dates, devices, or log types separately. |

Save the UTC time, device, log source, event reference, finding, and next action. If you use a VirusTotal score, record which indicator it applies to and when you checked it.

## Step 5: Hand off or close

Send corroborated findings to incident response for evidence preservation and containment under the approved process. Do not infer data theft or actor identity from a hostname match. Close the hunt when each hit has a disposition and any coverage gap has an owner.
