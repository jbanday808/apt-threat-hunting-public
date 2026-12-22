# MacFinger ClickFix / DownTheDRAIN: Offline PCAP Lab

[Threat Hunt index](../README.md) · [Publisher’s December 10, 2026 case page](https://www.malware-traffic-analysis.net/2026/12/10/index.html)

**Goal:** Trace the reported macOS ClickFix activity in a saved packet capture. This is a separate case from [RandApp / DotNetAgent](../randapp/README.md). The figures below document the offline workflow. Local identifiers and session headers are not included in the public write-up.

**Setup:** Kali Linux, 7-Zip, Wireshark or Zeek, and the publisher’s **22.1 MB PCAP ZIP**. Skip the separate malware archive. Read saved packets offline; do not replay packets, open the reported domains, or run files recovered from the capture.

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
Counts connections started by each IP. The busiest client is a starting point, not proof of compromise.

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

Match the HTTP response file IDs against `files.log`. Review the reported file type and missing-byte count. Then match the HTTP upgrade’s connection ID against `websocket.log`. A file record does not prove execution, and a WebSocket upgrade does not prove remote control.

**Figure 08.** Zeek file metadata and the matching WebSocket record. No payloads are shown.

![Zeek file and WebSocket metadata with the local client address removed](screenshots/08_file_and_websocket_metadata.png)

**Figure 09.** The packet reference and UTC timestamp in Wireshark. The address and packet-byte panes are excluded.

![Wireshark frame 36727 and its UTC arrival time](screenshots/09_wireshark_frame_36727.png)

**Figure 10.** The server’s protocol-switch response. Only the status line and upgrade headers are shown.

![HTTP 101 Switching Protocols and Upgrade websocket](screenshots/10_websocket_upgrade_response.png)

## Step 5: Check the reported lure hostname

Look for an exact hostname match in Zeek’s DNS query field and TLS server-name field. A DNS lookup is not a page visit. In the TLS log, `T` means the session was established, not that a user followed the prompt.

**Figure 11.** DNS lookup for the reported lure hostname.

![Zeek DNS lookup results for the reported lure hostname](screenshots/11_zeek_lure_dns.png)

**Figure 12.** Zeek TLS results for the same hostname.

![Zeek TLS handshake results for the reported lure hostname](screenshots/12_zeek_lure_tls.png)
