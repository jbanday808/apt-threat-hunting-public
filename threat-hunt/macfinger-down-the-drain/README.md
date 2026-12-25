# MacFinger ClickFix / DownTheDRAIN: Offline PCAP Lab

[Threat Hunt index](../README.md) · [Publisher’s December 10, 2026 case page](https://www.malware-traffic-analysis.net/2026/12/10/index.html)

**Goal:** Trace the reported macOS ClickFix activity in a saved packet capture. This is a separate case from [RandApp / DotNetAgent](../randapp/README.md). The figures below document the offline workflow. Local identifiers and session headers are not included in the public write-up.

**Setup:** Kali Linux, 7-Zip, Zeek, and Wireshark, and the publisher’s **22.1 MB PCAP ZIP**. Skip the separate malware archive. Read saved packets offline; do not replay packets, open the reported domains, or run files recovered from the capture.

**Hypothesis:** If the reported MacFinger activity is in this capture, the same client should appear in the lure-site traffic, the downloads, and the follow-on connections. Check each link rather than treating one match as proof of infection.

**What is a PCAP?** A PCAP (packet capture) is a saved record of network traffic. For example, an analyst can examine a recorded web connection without contacting the original website again. It only shows traffic captured within the recorded scope.

**What is Zeek?** Zeek is a network analysis tool that turns packet traffic into readable connection and protocol records. For example, an analyst can review which recorded hostnames a computer looked up. Network records alone do not prove that malware ran.

**What is ClickFix?** ClickFix is a social-engineering technique that makes a deceptive request appear to be a routine security or troubleshooting step. For example, a website might falsely tell a visitor to complete a verification. This guide reviews previously captured network traffic and does not demonstrate a user's action or malware execution.

## Tools and software

| Tool | What it does | Role in this guide |
|---|---|---|
| Kali Linux / 7-Zip | Provide a lab workspace and archive inspection. | Prepared the selected saved training capture. |
| SHA-256 | Creates a digital fingerprint. | Verified the capture as recorded in the guide. |
| Zeek | Produces readable network activity logs. | Followed recorded DNS and connection activity. |
| Wireshark | Displays captured network packets. | Cross-checked the saved session and protocol information. |

## Step 1: Prepare the capture

Run the commands one at a time in the same terminal.

~~~bash
ZIP="$HOME/Downloads/2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap.zip"
~~~
Sets the path to the downloaded ZIP. Change it if you saved the file elsewhere.

~~~bash
WORK=$(mktemp -d "$HOME/macfinger-pcap.XXXXXX")
~~~
Creates a fresh working folder.

**Figure 01.** The archive path and working folder are set. The terminal username and hostname are hidden in the public copy.

![Terminal commands setting the archive path and creating a fresh folder](screenshots/01_archive_and_workspace.png)

~~~bash
7z l "$ZIP"
~~~
Lists the contents without extracting anything.

**Figure 02.** The archive contains one PCAP, listed at 50,495,538 bytes uncompressed. The archive listing is not the packet capture time window.

![7-Zip listing one packet capture in the archive](screenshots/02_list_pcap_archive.png)

~~~bash
7z x "$ZIP" "-o$WORK" '*.pcap' '*.pcapng'
~~~
Extracts only capture files into the working folder. Enter the [publisher’s archive password](https://www.malware-traffic-analysis.net/about.html) when prompted.

**Figure 03.** 7-Zip reports successful extraction. This confirms the file was unpacked, not that any network indicator was observed.

![7-Zip reporting successful extraction of the PCAP](screenshots/03_extract_pcap_success.png)

~~~bash
find "$WORK" -type f \( -iname '*.pcap' -o -iname '*.pcapng' \) -print
~~~
Prints the full path to the extracted capture.

## Step 2: Verify and open the capture

~~~bash
PCAP="$WORK/2026-12-10-Macfinger-ClickFix-sends-DowntheDRAIN-infostealer.pcap"
~~~
Sets the capture path. If you opened a new terminal, use the full path returned in Step 1 instead.

~~~bash
sha256sum -- "$PCAP"
~~~
Records the file checksum so another analyst can verify they are using the same capture.

~~~bash
TZ=UTC capinfos -a -e -c "$PCAP"
~~~
Shows the first and last packet times in UTC, plus the packet count. Use this window for the investigation.

**Figure 04.** The capture contains about 45,000 packets from `2026-12-10 01:12:38.728129` through `02:36:09.887907` UTC. The screenshot records the SHA-256 checksum above the packet summary.

![Capture checksum and UTC packet time window](screenshots/04_pcap_checksum_and_utc_window.png)

~~~bash
LOGDIR=$(mktemp -d "$HOME/macfinger-zeek.XXXXXX")
~~~
Makes a separate output folder for Zeek logs.

~~~bash
cd "$LOGDIR"
~~~
Switches to that folder.

~~~bash
zeek -r "$PCAP"
~~~
Uses Zeek to read the capture offline and create logs.

~~~bash
ls -lh -- *.log
~~~
Lists the logs that were actually generated. Record any expected log that is missing before drawing conclusions.


**Figure 05.** Zeek produced 11 logs, including conn.log, dns.log, http.log, ssl.log, files.log, and websocket.log. A log’s presence is not evidence that a reported indicator is in it.

![Zeek command and the eleven generated logs](screenshots/05_zeek_log_inventory.png)

## Step 3: Identify the client and trace the reported traffic

~~~bash
zeek-cut id.orig_h < conn.log | sort | uniq -c | sort -nr | head -10
~~~
Counts the connections each client started and lists the busiest first. One client initiated 265 connection records in this capture. Use its source IP to follow the same computer across the logs. A high count alone does not show an infection.

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p method uri status_code < http.log |
  awk -F '\t' '$4=="2.56.127.220" || ($4=="83.141.88.113" && $5==8133)' |
  sort -k1,1
~~~
Reads saved HTTP metadata for the two servers reported by the publisher. Compare the client IP and UTC times to see whether the same client contacted both. Check the status codes and keep the Zeek connection IDs for later verification. Document metadata only; do not publish request bodies, cookies, credentials, or file contents. A matching request or response does not independently show execution or credential theft.


**Figure 06.** Example of comparing HTTP response metadata with a Zeek connection record. Local identifiers are redacted.

![Zeek HTTP and connection metadata with local identifiers redacted](screenshots/06_http_downloads_and_websocket.png)


**Figure 07.** VirusTotal reputation snapshot for the follow-on IP. Vendor ratings are supporting context, not packet evidence.

![VirusTotal reputation snapshot for the follow-on IP](screenshots/07_virustotal_follow_on_ip.png)

## Step 4: Cross-check the downloads and protocol upgrade

Start with the HTTP records from Step 3. HTTP 200 means the server returned a successful response; inspect the response metadata to see what Zeek recorded.

~~~bash
zeek-cut -u ts uid uri status_code response_body_len resp_fuids < http.log |
  awk -F '\t' '$3=="/7b5b0547a6391d" || $3=="/4de0614531e839"'
~~~
Shows the two reported downloads, their HTTP status, response sizes, and Zeek file IDs. Confirm the connection IDs match the records from Step 3.

~~~bash
zeek-cut -u ts fuid mime_type seen_bytes total_bytes missing_bytes < files.log
~~~
Match the **file IDs** from the HTTP results with the **fuid** column here. Zeek recorded a 4,697-byte shell script and a 35,236,672-byte Mach-O executable, with zero missing bytes in both records. Matching sizes and file types do not verify a published checksum or prove execution.

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p method uri status_code < http.log |
  awk -F '\t' '$5==8133 && $8==101'
~~~
Finds the HTTP 101 response and shows its **connection ID (uid)**. Match that ID against the entry in **websocket.log**. Then open the PCAP with **wireshark -n -r "$PCAP"** and use **tcp.port == 8133 && http.response.code == 101** in the display filter. This case shows the request in frame 36723 and the response in frame 36727. The response confirms the protocol switched to WebSocket; it does not show whether anyone remotely controlled the device.

**Figure 08.** Zeek file metadata and the matching WebSocket record. No payloads are shown.

![Zeek file and WebSocket metadata with the local client address removed](screenshots/08_file_and_websocket_metadata.png)

**Figure 09.** The packet reference and UTC timestamp in Wireshark. The address and packet-byte panes are excluded.

![Wireshark frame 36727 and its UTC arrival time](screenshots/09_wireshark_frame_36727.png)

**Figure 10.** The server’s protocol-switch response. Only the status line and upgrade headers are shown.

![HTTP 101 Switching Protocols and Upgrade websocket](screenshots/10_websocket_upgrade_response.png)

## Step 5: Check the reported lure hostname

~~~bash
zeek-cut -u ts id.orig_h query rcode_name answers < dns.log |
  awk -F '\t' 'tolower($3) ~ /^fern-moss-fiofkayn\.pro\.?$/'
~~~
Finds exact DNS lookups of the reported hostname. A lookup means the computer asked for the address, not that it visited the page.

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h server_name established < ssl.log |
  awk -F '\t' 'tolower($5) ~ /^fern-moss-fiofkayn\.pro\.?$/'
~~~
Finds the exact name in the TLS handshake. Check the same source client as Step 3. In the **established** column, **T** means the encrypted session was established. It does not reveal the page contents. Two sessions matched in this capture, the first about 92 seconds before the first download request.

**Figure 11.** DNS lookup for the reported lure hostname.

![Zeek DNS lookup results for the reported lure hostname](screenshots/11_zeek_lure_dns.png)

**Figure 12.** Zeek TLS results for the same hostname.

![Zeek TLS handshake results for the reported lure hostname](screenshots/12_zeek_lure_tls.png)

## Step 6: Write the findings and close

| UTC on December 10, 2026 | What the capture showed |
| --- | --- |
| 01:12:39 | The client looked up the reported lure hostname and established a TLS session to it. |
| 01:14:11–12 | The same client received the shell script and Mach-O file. The first observed follow-on POST was logged at 01:14:12. |
| 01:19:24 | The server returned HTTP 101 and accepted the WebSocket upgrade. Zeek and Wireshark corroborated it. |
| After the first download request | Repeated HTTP POSTs were recorded on the follow-on server. The reviewed HTTP rows included 43 POSTs to the telemetry path and 64 to the credentials-named path. Those counts are log rows, not distinct sessions or stolen credentials. |

**Conclusion:** The capture corroborates the reported network activity. It does not establish what the user clicked or pasted, whether the downloads executed, whether credentials were stolen, or whether anyone controlled the Mac. No endpoint logs were examined.

**Context:** VirusTotal ratings and registration data can help prioritize a lead, but are not packet evidence. A later certificate naming a different host was not used to attribute the December 10 traffic.

**Handoff:** Record the PCAP checksum, UTC window, relevant Zeek IDs, and Wireshark frame references. Share only redacted figures; keep the capture, raw headers, tokens, and payloads out of the public repository. This is a training case, separate from RandApp.
