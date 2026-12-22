# MacFinger ClickFix / DownTheDRAIN: Offline PCAP Lab

[Threat Hunt index](../README.md) · [Publisher’s December 10, 2026 case page](https://www.malware-traffic-analysis.net/2026/12/10/index.html)

**Goal:** Trace the reported macOS ClickFix activity in a saved packet capture. This is a separate case from [RandApp / DotNetAgent](../randapp/README.md). Only capture preparation has been documented so far; network findings are pending.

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
