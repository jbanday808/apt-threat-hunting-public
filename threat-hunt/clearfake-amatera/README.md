# ClearFake ClickFix (Fake CAPTCHA): Proactive Threat Hunt

[Threat Hunt index](../README.md) · [Incident report](incident-report.md) · [MITRE ATT&CK mapping](mitre-attack.md) · [Suricata rules](clearfake-hunt.rules) · [Rule explanations](suricata-rules-explained.md) · [YARA IOC rule](clearfake-hostname-iocs.yar) · [Tools used](#tools-used) · [Screenshot index](#screenshot-index) · [References](#references)

**Lab role:** Cyber Threat Hunter. **Question:** Did one Windows client contact the reported ClearFake delivery host and follow-on infrastructure? **Scope:** One published ACR/Amatera Windows training capture. The capture window is **November 13, 2026, 22:40:54–22:47:26 UTC (12:40:54–12:47:26 p.m. HST)**. Kali was used to analyze the saved packets offline.

**Result:** The same client contacted the reported delivery hostname and **all five** follow-on hostnames in **six established TLS sessions**. Two case-specific Suricata rules produced **seven alerts** in the training capture and **zero** in a nonmatching GitLab TLS control. Endpoint execution, payload identity, and credential theft were not established. This is **CAT 0: Training and Exercises**, used as a lab label, not a live incident or a finding about the analyst’s browser.

## Before you start: lab values used in this guide

| Value | Worked example | What to do in your lab |
| --- | --- | --- |
| Evidence source | [Published ClearFake ACR/Amatera infection PCAP](https://www.malware-traffic-analysis.net/2026/11/13/index.html) | Use the **39.4 MB infection capture**, not the notes archive or the separate HTTPS capture. |
| Case client | `10.11.13.128` | This address belongs to the published capture. Pick the client from your own log inventory when using different authorized data. |
| Time and packet scope | **22:40:54.349587–22:47:26.160508 UTC; 51,294 packets** | Use the capture’s own timestamps and packet count, not file modification dates. |
| Reviewed sources | Zeek DNS, TLS, connection, HTTP and file metadata; Wireshark frames; Suricata EVE alerts | Use Zeek UIDs from the same run to join TLS and connection records. No raw packet capture or endpoint logs are included here. |
| Suricata tests | **8.0.4**; SIDs **9002101** and **9002102**; GitLab TLS stream **52** | Keep each test in a new output folder. If using a different capture, select a new nonmatching control. |

Keep the shell variables in the same terminal. Work from the saved capture only: do not visit indicators, run captured commands, extract or execute objects from traffic, or replay packets onto a network.

## Tools used

| Tool | What it did in this hunt |
| --- | --- |
| Kali Linux terminal | Ran the analysis on saved files, without replaying traffic onto a network. |
| 7-Zip (`7z`) | Listed the archive contents and extracted the selected packet capture. |
| Kali shell utilities | `stat` and `ls` checked files and sizes; `sha256sum` recorded the capture checksum; `mktemp` and `cd` set up working folders. `awk`, `grep`, `sort`, `uniq`, and `head` filtered, ordered, and counted records. `cat` and `printf` wrote the rules and test text or printed values. |
| Wireshark, `capinfos`, and TShark | Wireshark inspected the HTTP redirect and TLS handshakes; `capinfos` confirmed the packet count and time window; TShark saved one GitLab TLS stream as a nonmatching control. |
| Zeek and `zeek-cut` | Turned packets into searchable logs and selected the fields needed to connect DNS, TLS, HTTP, file, and connection records. |
| Suricata and `jq` | Suricata tested the two alert-only rules against saved packets; `jq` filtered and counted the resulting alerts in `eve.json`. |
| VirusTotal | Added later reputation context for two hostnames, not proof of what the sessions carried. |
| GitHub and `curl` | GitHub hosted the versioned YARA rule; `curl` downloaded that exact revision for the Kali test. |
| YARA | Tested a known match and a lookalike, then checked the saved Zeek `ssl.log` for listed hostnames. |

## Step 1: State the hypothesis and verify the inputs

### Hypothesis

If the same Windows client contacted the reported delivery infrastructure and then began follow-on communications, the capture should show a DNS lookup and established TLS session for the delivery hostname, plus later established TLS sessions to the reported follow-on hostnames. Match the client, hostname, destination and time. Look for overlap before inferring sequence; a missing data source is a coverage gap, not evidence that nothing happened.

Use the **39.4 MB infection PCAP ZIP** on the [publisher’s case page](https://www.malware-traffic-analysis.net/2026/11/13/index.html). The notes ZIP and the separate HTTPS set are different inputs. In a Kali shell, set the archive path (the publisher’s filename is spelled `CleaFake`):

~~~bash
ZIP="$HOME/Downloads/2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap.zip"
~~~

**What it does:** `ZIP=…` stores the full archive path so later commands can refer to it as `$ZIP`.

Adjust it if your download folder differs.

~~~bash
stat -c '%s bytes  %n' -- "$ZIP"
~~~

**What it does:** `stat -c` prints the ZIP’s exact byte count (`%s`) and filename (`%n`).

The published ZIP size is **39,411,031 bytes**. A size match is not a checksum verification.

~~~bash
7z l "$ZIP"
~~~

**What it does:** `7z l` lists ZIP entries without extracting them.

Verify the capture filename before continuing.

~~~bash
WORK=$(mktemp -d "$HOME/clearfake-amatera.XXXXXX")
~~~

**What it does:** `mktemp -d` creates a new case folder and saves its path in `WORK`.

Keep running the commands in the same terminal because the variables apply to this shell.

~~~bash
7z x -o"$WORK" "$ZIP" '2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap'
~~~

**What it does:** `7z x` extracts only the named capture; `-o` sets the destination folder.

If prompted, enter the password interactively. Do not continue if extraction reports an error.

**Figure 01.** 7-Zip read the published capture archive and extracted the packet capture.

![7-Zip read the published capture archive and extracted the packet capture.](screenshots/01_archive_extraction.png)

~~~bash
PCAP="$WORK/2026-11-13-CleaFake-pushes-ACR-Amatera-Stealer-on-Windows.pcap"
~~~

**What it does:** `PCAP=…` stores the extracted capture’s path, not the ZIP’s path.

The ZIP and PCAP are separate evidence objects.

~~~bash
ls -lh -- "$PCAP"
~~~

**What it does:** `ls -lh` lists the capture and shows its size in readable units.

~~~bash
sha256sum -- "$PCAP"
~~~

**What it does:** `sha256sum` calculates the extracted PCAP’s SHA-256 checksum.

The analyst recorded `0afce482ca8fbea1d2862541aeceeec53f0bfb0b8ceaecb0ed51c14d16f9ecba`. This is a local evidence checksum, not a publisher-signed authenticity check.

~~~bash
TZ=UTC capinfos -a -e -c "$PCAP"
~~~

**What it does:** `capinfos` shows the earliest packet (`-a`), latest packet (`-e`), and packet count (`-c`); `TZ=UTC` sets the displayed time zone.

The capture covered **2026-11-13 22:40:54.349587–22:47:26.160508 UTC** and contained **51,294 packets**, independently reported by Suricata and Wireshark. Use packet times, not archive or file modification times.

**Figure 02.** Capture SHA-256 and UTC time range recorded before analysis.

![Capture SHA-256 and UTC time range recorded before analysis.](screenshots/02_capture_checksum_time_window.png)

## Step 2: Build the Zeek inventory and identify the client

~~~bash
LOGDIR=$(mktemp -d "$WORK/zeek.XXXXXX")
~~~

**What it does:** `mktemp -d` creates a fresh Zeek output folder and saves it as `LOGDIR`.

~~~bash
cd "$LOGDIR"
~~~

**What it does:** `cd` switches to the folder where Zeek will write its logs.

~~~bash
zeek -r "$PCAP"
~~~

**What it does:** `zeek -r` analyzes the saved capture and writes metadata logs without sending packets.

~~~bash
ls -lh -- *.log
~~~

**What it does:** `ls -lh` lists the generated `.log` files and their sizes.

This run produced `conn.log`, `dns.log`, `files.log`, `http.log`, `packet_filter.log`, `ssl.log`, and `x509.log`. The commands below use Zeek’s default tab-separated format.

**Figure 03.** Zeek produced seven logs from the saved capture.

![Zeek produced seven logs from the saved capture.](screenshots/03_zeek_log_inventory.png)

~~~bash
zeek-cut id.orig_h < conn.log | sort | uniq -c | sort -nr | head
~~~

**What it does:** `zeek-cut` selects source IPs. `sort` groups identical IPs, `uniq -c` counts them, and `sort -nr | head` shows the highest counts first.

**10.11.13.128** originated **133 of 134** rows, so use it as the candidate client. Volume alone does not prove which system was infected.

**Figure 04.** One client originated 133 of 134 Zeek connection records.

![One client originated 133 of 134 Zeek connection records.](screenshots/04_primary_client_counts.png)

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p method host status_code request_body_len response_body_len < http.log
~~~

**What it does:** `zeek-cut -u` prints UTC timestamps and selected HTTP fields, including method, status, and body sizes, without printing the bodies.

One plaintext GET from the candidate client to `gitlab.com` returned **301** at **22:43:04 UTC**. The body was **167 bytes**.

**Figure 05.** Zeek logged the GitLab GET and HTTP 301 response.

![Zeek logged the GitLab GET and HTTP 301 response.](screenshots/05_plaintext_http_redirect.png)

## Step 3: Verify the GitLab redirect in Zeek and Wireshark

~~~bash
zeek-cut -u ts uid host status_code response_body_len resp_fuids < http.log
~~~

**What it does:** `zeek-cut` displays the response file IDs (`resp_fuids`) along with the HTTP status and size.

~~~bash
zeek-cut -u ts fuid conn_uids mime_type seen_bytes total_bytes < files.log
~~~

**What it does:** `zeek-cut` displays Zeek’s file identifiers, types, and byte counts without extracting a file.

**Figure 06.** Zeek recorded a 167-byte HTML file; this is not a malware sample.

![Zeek recorded a 167-byte HTML file; this is not a malware sample.](screenshots/06_zeek_file_record.png)

The same file ID, `FtUFtz4kana1qTpJla`, appears in both records and ties the **167-byte HTML** to the **301 response**, not to a downloaded stealer.

**Figure 07.** The HTTP response file ID matches the 167-byte HTML record.

![The HTTP response file ID matches the 167-byte HTML record.](screenshots/07_redirect_file_id_match.png)

~~~bash
wireshark -n -r "$PCAP"
~~~

**What it does:** `wireshark -r` opens the saved capture; `-n` prevents name lookups.

In the display filter bar, enter:

~~~text
ip.src == 172.65.251.78 && ip.dst == 10.11.13.128 && http.response.code == 301
~~~

**What it does:** The display filter shows only HTTP 301 replies from the recorded server to the training client.

**Figure 08.** Wireshark located the HTTP 301 reply at frame 217.

![Wireshark located the HTTP 301 reply at frame 217.](screenshots/08_wireshark_frame_217.png)

Inspect **frame 217** and expand **Hypertext Transfer Protocol → Location**. At **22:43:05.046246 UTC**, the reply redirected the same GitLab raw-file path from HTTP to HTTPS. The paired request advertised a Windows PowerShell 5.1 User-Agent. That header supports a scripted-request hypothesis, but is not proof of which process ran. Do not open the raw-file URL. A GitLab domain match by itself is not a malicious indicator.

**Figure 09.** TCP stream 51 shows the PowerShell User-Agent and HTTPS redirect to the same GitLab path. The path is redacted.

![TCP stream 51 shows the PowerShell User-Agent and HTTPS redirect to the same GitLab path. The path is redacted.](screenshots/09_wireshark_redirect_headers.png)

## Step 4: Corroborate delivery-side contact

~~~bash
zeek-cut -u ts id.orig_h query rcode_name answers < dns.log |
awk -F '\t' '$2=="10.11.13.128" && tolower($3) ~ /(^|\.)(gitlab\.com|palegrove\.cc)\.?$/' |
sort -k1,1
~~~

**What it does:** `zeek-cut` selects DNS fields, `awk` keeps lookups by the client for the two domain suffixes, and `sort` orders the rows by UTC time.

At **22:43:25 UTC**, one answer for the full reported delivery hostname was **172.67.190.65**. DNS resolution alone does not show a connection.

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p server_name established < ssl.log |
awk -F '\t' '$3=="10.11.13.128" && tolower($6) ~ /(^|\.)(gitlab\.com|palegrove\.cc)\.?$/' |
sort -k1,1
~~~

**What it does:** `zeek-cut` selects TLS fields, `awk` keeps the client’s two hostname suffixes, and `sort` puts the results in UTC order.

The client established TLS to GitLab at **22:43:06 UTC** and to the exact reported Palegrove hostname at **22:43:27 UTC**, using an IP in the DNS answer. Match DNS and TLS using client, time, and answer IP. Use the same Zeek UID to correlate TLS and connection logs.

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p duration orig_bytes resp_bytes conn_state < conn.log |
awk -F '\t' '$2=="CqclU22nWe3HAQhHU2" || $2=="CbVwwXyDmvHNmwzV7"'
~~~

**What it does:** `zeek-cut` shows connection duration, byte direction, and state; `awk` keeps only the two previously identified connection UIDs.

GitLab sent **232,319** bytes towards the client; the reported delivery host sent **6,559,210** bytes towards it. Both used TCP 443. The delivery-side connection began about **21 seconds after** the GitLab connection began, but the two sessions overlapped about **103 seconds**. Do not infer that one download completed and launched the next stage. Zeek reports TCP payload estimates; encrypted byte counts do not identify a specific file.

**Figure 10.** Zeek shows 6,559,210 responder bytes on the Palegrove TLS connection.

![Zeek shows 6,559,210 responder bytes on the Palegrove TLS connection.](screenshots/10_tls_delivery_byte_counts.png)

In Wireshark you can confirm the delivery-side Client Hello using this display filter:

~~~text
ip.src == 10.11.13.128 && tls.handshake.extensions_server_name == "d8815f-0edc4e94-b0180ec9a046a1e0b.palegrove.cc"
~~~

**What it does:** The display filter shows TLS handshake packets from the client that advertise the exact reported delivery hostname.

The exact hostname is an indicator for an authorized search, not a URL to visit. [ThreatFox submission referencing this case](https://threatfox.abuse.ch/ioc/2052962/) identifies the hostname as payload-delivery infrastructure. This capture independently corroborates the hostname contact; the encrypted path and file identity are externally reported, not verified here.

## Step 5: Hunt the five reported follow-on hostnames

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h server_name established < ssl.log |
awk -F '\t' '$3=="10.11.13.128" && $1 >= "2026-11-13T22:43:26" && tolower($5) ~ /^(brunchusher\.global|socket\.hollowick\.cc|edge\.wickenfell\.cc|we\.datanode\.in\.net|reg\.datanode\.in\.net)\.?$/' |
sort -k1,1
~~~

**What it does:** `zeek-cut` selects TLS records. `awk` matches the client, start time, and five exact hostnames, then `sort` puts the rows in UTC order.

Expect six established TLS rows, since one hostname appears twice. The addresses in the destination column are not equivalent to unique hostnames on shared infrastructure.

| First TLS timestamp (UTC) | Follow-on hostname | Established sessions |
| --- | --- | ---: |
| 22:44:50 | `socket.hollowick[.]cc` | 1 |
| 22:45:13 | `we.datanode.in[.]net` | 1 |
| 22:45:13 | `edge.wickenfell[.]cc` | 1 |
| 22:45:17 | `reg.datanode.in[.]net` | 2 |
| 22:45:27 | `brunchusher[.]global` | 1 |

**Figure 11.** Zeek shows six established TLS sessions to five reported hostnames.

![Zeek shows six established TLS sessions to five reported hostnames.](screenshots/11_follow_on_tls_matches.png)

A later VirusTotal snapshot showed **11/92** flags for `brunchusher[.]global`. The lookup adds reputation context for this hostname; it does not show what its TLS session carried.

**Figure 12.** Later VirusTotal context for one hostname; not evidence of packet contents.

![Later VirusTotal context for one hostname; not evidence of packet contents.](screenshots/12_brunchusher_reputation.png)

~~~bash
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p duration orig_bytes resp_bytes conn_state < conn.log |
awk -F '\t' '$2 ~ /^(CH0f3bw966KuNjLG|C4YayT3wN9FpDSKQ4|CneSkDrM8UgaXdT1l|CzXr571yBTUCWzDZEd|Cztlg64ZM4HKzxiHzg|CPO3mS26TfB9M8dc9j)$/' |
sort -k1,1
~~~

**What it does:** `zeek-cut` selects connection fields. `awk` keeps the six TLS UIDs, and `sort` orders the results by time.

If your own run assigns different UIDs, replace these with the six UIDs your TLS search returned. These sessions accounted for **27,127 client-to-server bytes** and **12,073,172 server-to-client bytes**. Five client-initiated resets (`RSTO`) were observed; the remaining session was established without a termination observed (`S1`). Neither state proves a security block. The observed traffic was predominantly inbound, and the content is encrypted; these counts do not prove credential theft.

**Figure 13.** Connection records show direction and byte counts for the six sessions.

![Connection records show direction and byte counts for the six sessions.](screenshots/13_follow_on_connection_bytes.png)

A separate later VirusTotal snapshot showed **7/92** flags for `edge.wickenfell[.]cc`. Both reputation snapshots are later context, not capture-time packet evidence. Prefer the exact SNI to a shared destination IP when matching this case.

**Figure 14.** Later VirusTotal context for another hostname; not evidence of execution.

![Later VirusTotal context for another hostname; not evidence of execution.](screenshots/14_wickenfell_reputation.png)

## Step 6: Validate the Suricata rules on the full capture

New to Suricata? Read the [line-by-line explanation of both rules](suricata-rules-explained.md), then use the tested rule file below.

Create `clearfake-hunt.rules` in the current Zeek output folder. Copy and paste the whole block, including the last `EOF` on its own line. The [repository rule file](clearfake-hunt.rules) includes line-by-line comments; its two active rules match the copy-ready block below.

~~~bash
cat > clearfake-hunt.rules <<'EOF'
alert tls any any -> any any (msg:"LAB ClearFake reported delivery hostname"; tls.sni; content:"d8815f-0edc4e94-b0180ec9a046a1e0b.palegrove.cc"; nocase; startswith; endswith; sid:9002101; rev:1;)
alert tls any any -> any any (msg:"LAB ClearFake reported follow-on hostname"; tls.sni; pcre:"/^(brunchusher\.global|socket\.hollowick\.cc|edge\.wickenfell\.cc|we\.datanode\.in\.net|reg\.datanode\.in\.net)$/i"; sid:9002102; rev:1;)
EOF
~~~

**What it does:** `cat` writes the two rule lines to `clearfake-hunt.rules`. `EOF` ends the pasted block; `>` replaces an existing file.

Use the fresh case directory so you don’t replace an existing rules file you want to keep.

The first uses an exact TLS hostname for the reported delivery session; the second uses an anchored list of five exact follow-on hostnames. These are **alert-only** detections for this case, not family-wide Amatera coverage.

**Figure 15.** Two alert-only TLS hostname rules were created for the training case.

![Two alert-only TLS hostname rules were created for the training case.](screenshots/15_suricata_rule_creation.png)

~~~bash
grep -c '^alert ' clearfake-hunt.rules
~~~

**What it does:** `grep -c` counts only the active lines beginning with `alert`, ignoring the explanatory comments. Expect `2`.

~~~bash
TESTOUT=$(mktemp -d "$WORK/suricata-test.XXXXXX")
~~~

**What it does:** `mktemp -d` gives the configuration test its own writable output folder.

This avoids changing permissions on the system log directory.

~~~bash
suricata -T -l "$TESTOUT" -c /etc/suricata/suricata.yaml -S "$PWD/clearfake-hunt.rules"
~~~

**What it does:** `suricata -T` validates the configuration (`-c`) and selected rules (`-S`) without running a capture. `-l` sets the log directory.

Adjust the configuration path for your system. Do not start the replay if validation fails.

~~~bash
FINALOUT=$(mktemp -d "$WORK/suricata-positive.XXXXXX")
~~~

**What it does:** `mktemp -d` gives the positive replay a fresh folder so older alert rows won’t affect the count.

~~~bash
suricata -r "$PCAP" -l "$FINALOUT" -c /etc/suricata/suricata.yaml -S "$PWD/clearfake-hunt.rules"
~~~

**What it does:** `suricata -r` reads the saved PCAP offline, `-S` loads only the case rules, and `-l` writes results to the new folder.

The tested version was Suricata **8.0.4**. Verify the run processes **51,294 packets** and produces an EVE log; packets read alone do not prove alerts fired.

**Figure 16.** A clean Suricata replay processed 51,294 packets.

![A clean Suricata replay processed 51,294 packets.](screenshots/16_suricata_offline_replay.png)

~~~bash
jq -r 'select(.event_type=="alert" and (.alert.signature_id==9002101 or .alert.signature_id==9002102)) | .alert.signature_id' "$FINALOUT/eve.json" | sort | uniq -c
~~~

**What it does:** `jq` keeps only alerts for the two rule IDs; `sort | uniq -c` counts how often each ID appears.

The verified result was **1 alert for 9002101** and **6 for 9002102**, agreeing with the counts from Zeek.

**Figure 17.** Positive test: one delivery hostname alert and six follow-on hostname alerts.

![Positive test: one delivery hostname alert and six follow-on hostname alerts.](screenshots/17_suricata_positive_alert_counts.png)

## Step 7: Validate the rules on a nonmatching TLS stream

The comparison is a nonmatching GitLab TLS stream from the same PCAP. It is not a declaration that all activity on that stream was benign.

~~~bash
STREAM=$(tshark -n -r "$PCAP" -Y 'tls.handshake.type == 1 && tls.handshake.extensions_server_name == "gitlab.com"' -T fields -e tcp.stream | awk 'NF && !seen++ {print}')
~~~

**What it does:** `tshark` filters the saved packets for a GitLab Client Hello and reads its TCP stream number. `awk` keeps the first nonblank number.

This case returned stream **52**.

~~~bash
printf 'GitLab TCP stream: %s\n' "$STREAM"
~~~

**What it does:** `printf` prints the selected stream number so you can confirm it before exporting.

If blank, stop rather than exporting an empty control.

~~~bash
NEGOUT=$(mktemp -d "$WORK/suricata-negative.XXXXXX")
~~~

**What it does:** `mktemp -d` creates a separate folder for the negative-control capture and logs.

~~~bash
tshark -n -r "$PCAP" -Y "tcp.stream == $STREAM" -w "$NEGOUT/gitlab-control.pcap"
~~~

**What it does:** `tshark -Y` selects the identified TCP stream, and `-w` saves just that traffic to a new PCAP.

It does not replay traffic.

~~~bash
suricata -r "$NEGOUT/gitlab-control.pcap" -l "$NEGOUT" -c /etc/suricata/suricata.yaml -S "$PWD/clearfake-hunt.rules"
~~~

**What it does:** `suricata -r` processes the saved control using the same rule file and writes the output separately.

The verified run processed **262 packets**. An empty capture is not a valid control.

~~~bash
jq -s '[.[] | select(.event_type=="alert" and (.alert.signature_id==9002101 or .alert.signature_id==9002102))] | length' "$NEGOUT/eve.json"
~~~

**What it does:** `jq -s` reads the EVE events together, selects the two rule IDs, and returns the number of matching alerts.

The verified result was **0 alerts** for these two rules. This establishes that the rules matched the expected hostnames in one capture and did not match this one nonmatching TLS stream. It does not establish a false-positive rate or coverage of every Amatera variant.

## Step 8: Document the finding and handoff

| Evidence | What it supports |
| --- | --- |
| Frame 217, HTTP 301, matching Zeek file ID | Same GitLab path redirected to HTTPS. The 167-byte body was redirect HTML. |
| Matching DNS answer, TLS hostname, and Zeek connection UID | The client reached the reported delivery hostname and received substantial encrypted traffic. |
| Five reported names, six TLS sessions, seven matching Suricata alerts across both rules | The capture corroborates contact with the reported infrastructure and validates two exact-hostname detections on this input. |
| Missing endpoint evidence and encrypted content | Process execution, payload identity, persistence, credential collection, and exfiltration are **not established** by this analysis. |

**Verdict:** The hypothesis is supported for **network contact and relative ordering**. It is not proven that a particular script ran or that one session caused the next. This was a training exercise; no conclusion about a live endpoint follows from this capture.

**Handoff:** “One training client contacted the reported delivery hostname and five follow-on hostnames. Zeek showed six established follow-on TLS sessions. Suricata returned seven alerts on the training capture and zero on one nonmatching TLS control. This evidence does not identify the encrypted payload or confirm execution or credential theft.” See the [incident report](incident-report.md) for the full timeline, confidence, and evidence limits.

## Step 9: Optional YARA triage of saved text evidence

Use the [ClearFake YARA rule](clearfake-hostname-iocs.yar) for a **local copy of a text artifact**, such as a Zeek export or a sanitized transcript. Save the `.yar` file in the current working directory before running the commands. Suricata inspects the TLS hostname in packets; YARA looks for hostname text in a file. This rule does not parse the PCAP, decrypt TLS, fetch a URL, identify an Amatera binary, or prove execution.

| Rule part | What it does |
| --- | --- |
| `meta` | Records the case reference, scope, and version without affecting a match. |
| `$delivery` | Looks for the reported delivery hostname. |
| `$follow_on` | Looks for any of the five reported follow-on hostnames. |
| `ascii nocase` | Looks for ordinary ASCII hostname text and ignores capitalization. |
| Boundary checks | Reject a hostname embedded in a longer hostname; an optional trailing dot permits DNS fully qualified notation. The pattern is still a text match, not a URL parser. |
| `any of them` | Flags the file if either pattern appears. A threat report or the analyst’s own notes can also match. |

### Run harmless controls

~~~bash
YRWORK=$(mktemp -d "$WORK/yara.XXXXXX")
~~~

**What it does:** Creates a fresh folder for the synthetic controls.

~~~bash
printf '%s\n' 'TLS SNI: REG.DATANODE.IN.NET' > "$YRWORK/positive.txt"
~~~

**What it does:** Writes one observed hostname in uppercase to a test file. It sends no network requests.

~~~bash
printf '%s\n' 'TLS SNI: gitlab.com' 'Lookalike: xreg.datanode.in.net' 'Lookalike: reg.datanode.in.net.example' > "$YRWORK/negative.txt"
~~~

**What it does:** Writes one nonmatching hostname and two lookalikes to a test file.

~~~bash
yara -s clearfake-hostname-iocs.yar "$YRWORK/positive.txt"
~~~

**What it does:** Scans the positive file and shows the matching rule and string. Expect `ClearFake_20261113_Hostname_IOC` and `$follow_on`.

~~~bash
yara clearfake-hostname-iocs.yar "$YRWORK/negative.txt"
~~~

**What it does:** Scans the negative file. Expect no match output if the command exits successfully.

**Rule validation:** YARA 4.5.4 compiled the rule and passed 13 synthetic tests: eight matches (including all six names) and five nonmatches (including hostname lookalikes). Those tests used text fixtures, not malware samples or live traffic.

On Kali with YARA **4.5.7**, the uppercase `SOCKET.HOLLOWICK.CC.` fixture matched, and the longer lookalike `socket.hollowick.cc.example.org` returned no match. The screenshot shows the specific fixtures used in that run.

![YARA positive and lookalike controls on Kali](screenshots/18_yara_control_results.png)

*Figure 18. YARA matched `positive.txt` and did not report a match for `negative.txt`. Local paths and prompt details are redacted.*

### Scan your preserved Zeek TLS log

~~~bash
yara clearfake-hostname-iocs.yar "$LOGDIR/ssl.log"
~~~

**What it does:** Scans the saved TLS text log for references without displaying matching text. A match is a file-level triage lead; go back to Zeek for the host, time, and number of sessions. Do not treat one YARA match as one connection.

![YARA match in the saved Zeek TLS log](screenshots/19_yara_zeek_tls_log_match.png)

*Figure 19. YARA 4.5.7 reported `ClearFake_20261113_Hostname_IOC` for the saved `ssl.log`. This confirms a hostname reference, not malware execution or a count of TLS sessions.*

## Mitigations

| Priority | Action | How to verify |
| --- | --- | --- |
| Prevent the lure from leading to execution | Teach users that a verification page should never ask them to paste and run a shell command; preserve the prompt or URL and report it through the approved channel. | In a harmless awareness exercise, confirm users know the reporting route. Do not reproduce the malicious workflow. |
| Corroborate endpoint activity | For an authorized investigation, align browser or proxy history with DNS/TLS, EDR process records, and available PowerShell logging. | Match the same endpoint and UTC window; collect the process record before labeling execution or file delivery confirmed. |
| Enforce targeted controls | Start with alert-only monitoring for the exact reported hostnames. Escalate a corroborated endpoint finding through the approved response process. | Validate expected alerts on approved traffic and review impact before blocking; do not block the whole GitLab service or a shared CDN address solely from this capture. |

## MITRE ATT&CK mapping

[Read the separate evidence-to-technique mapping](mitre-attack.md). It distinguishes packet observations, behaviors reported by the publisher or submitter, and endpoint behaviors the PCAP could not establish.

## Troubleshooting and fixes

| Symptom | Fix |
| --- | --- |
| Archive not found, or only a small notes ZIP exists | Use the publisher’s 39.4 MB infection PCAP archive and confirm its filename and location. |
| Suricata says the PCAP filename is empty | Set `PCAP` again in this shell and confirm it with `ls -lh -- "$PCAP"`. |
| Suricata cannot write to the system log directory | Specify a writable per-run path using `-l`. Do not loosen permissions on system logs. |
| Multiple replays used one output folder | Repeat once in a fresh folder before counting alerts, so older rows do not inflate the result. |
| Zeek has no hostname for a flow | Check sensor/capture coverage, then DNS and packet metadata. Encrypted or unavailable SNI is a visibility limit, not proof of no contact. |
| Exact UIDs differ on a new Zeek run | Use the UIDs from that run’s `ssl.log`, not the case examples, when looking up `conn.log`. |

## Screenshot index

All 19 supplied screenshots are embedded above as public-safe copies. The original screenshots, packet capture, and any unredacted material are not included. The Suricata negative-control result is documented from terminal output; no screenshot was supplied for that check.

- [01_archive_extraction.png](screenshots/01_archive_extraction.png) — 7-Zip read the published capture archive and extracted the packet capture.
- [02_capture_checksum_time_window.png](screenshots/02_capture_checksum_time_window.png) — Capture SHA-256 and UTC time range recorded before analysis.
- [03_zeek_log_inventory.png](screenshots/03_zeek_log_inventory.png) — Zeek produced seven logs from the saved capture.
- [04_primary_client_counts.png](screenshots/04_primary_client_counts.png) — One client originated 133 of 134 Zeek connection records.
- [05_plaintext_http_redirect.png](screenshots/05_plaintext_http_redirect.png) — Zeek logged the GitLab GET and HTTP 301 response.
- [06_zeek_file_record.png](screenshots/06_zeek_file_record.png) — Zeek recorded a 167-byte HTML file; this is not a malware sample.
- [07_redirect_file_id_match.png](screenshots/07_redirect_file_id_match.png) — The HTTP response file ID matches the 167-byte HTML record.
- [08_wireshark_frame_217.png](screenshots/08_wireshark_frame_217.png) — Wireshark located the HTTP 301 reply at frame 217.
- [09_wireshark_redirect_headers.png](screenshots/09_wireshark_redirect_headers.png) — TCP stream 51 shows the PowerShell User-Agent and HTTPS redirect to the same GitLab path. The path is redacted.
- [10_tls_delivery_byte_counts.png](screenshots/10_tls_delivery_byte_counts.png) — Zeek shows 6,559,210 responder bytes on the Palegrove TLS connection.
- [11_follow_on_tls_matches.png](screenshots/11_follow_on_tls_matches.png) — Zeek shows six established TLS sessions to five reported hostnames.
- [12_brunchusher_reputation.png](screenshots/12_brunchusher_reputation.png) — Later VirusTotal context for one hostname; not evidence of packet contents.
- [13_follow_on_connection_bytes.png](screenshots/13_follow_on_connection_bytes.png) — Connection records show direction and byte counts for the six sessions.
- [14_wickenfell_reputation.png](screenshots/14_wickenfell_reputation.png) — Later VirusTotal context for another hostname; not evidence of execution.
- [15_suricata_rule_creation.png](screenshots/15_suricata_rule_creation.png) — Two alert-only TLS hostname rules were created for the training case.
- [16_suricata_offline_replay.png](screenshots/16_suricata_offline_replay.png) — A clean Suricata replay processed 51,294 packets.
- [17_suricata_positive_alert_counts.png](screenshots/17_suricata_positive_alert_counts.png) — Positive test: one delivery hostname alert and six follow-on hostname alerts.

- [18_yara_control_results.png](screenshots/18_yara_control_results.png) — Kali positive and lookalike controls.
- [19_yara_zeek_tls_log_match.png](screenshots/19_yara_zeek_tls_log_match.png) — File-level YARA match on the preserved Zeek TLS log.

## References

### Case evidence and reputation

- [Malware-Traffic-Analysis.net: November 13 ClearFake ClickFix capture and notes](https://www.malware-traffic-analysis.net/2026/11/13/index.html)
- [ThreatFox: delivery hostname and follow-on indicators](https://threatfox.abuse.ch/ioc/2052962/)
- VirusTotal reputation snapshots: [brunchusher case figure](screenshots/12_brunchusher_reputation.png) and [wickenfell case figure](screenshots/14_wickenfell_reputation.png). These are later lookups, not capture-time evidence.

### Tool and rule documentation

- [7-Zip project](https://www.7-zip.org/) · [curl command-line manual](https://curl.se/docs/manpage.html)
- [Zeek connection states and byte counts](https://docs.zeek.org/en/lts/scripts/base/protocols/conn/main.zeek.html) · [Zeek TLS logs](https://docs.zeek.org/en/current/reference/logs/ssl.html)
- [Wireshark HTTP fields](https://www.wireshark.org/docs/dfref/h/http.html) · [capinfos manual](https://www.wireshark.org/docs/man-pages/capinfos.html) · [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Suricata rule structure](https://docs.suricata.io/en/suricata-8.0.4/rules/intro.html) · [TLS SNI rules](https://docs.suricata.io/en/suricata-8.0.4/rules/tls-keywords.html#tls-sni) · [Payload match keywords](https://docs.suricata.io/en/suricata-8.0.4/rules/payload-keywords.html) · [Rule metadata](https://docs.suricata.io/en/suricata-8.0.4/rules/meta.html) · [Offline replay options](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html)
- [jq manual](https://jqlang.org/manual/) · [YARA rule syntax](https://yara.readthedocs.io/en/stable/writingrules.html) · [YARA command-line reference](https://yara.readthedocs.io/en/stable/commandline.html) · [Exact YARA revision tested on Kali](https://github.com/jbanday808/apt-threat-hunting-public/blob/d9c99e7c11f904d2b27679ed22f3d816bd8f4515/threat-hunt/clearfake-amatera/clearfake-hostname-iocs.yar)

### Reporting and technique mapping

- [CJCSM 6510.01B: incident categories](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52) and [category disposition guidance](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=53)
- MITRE ATT&CK: [T1204.004](https://attack.mitre.org/techniques/T1204/004/) · [T1059.001](https://attack.mitre.org/techniques/T1059/001/) · [T1102.001](https://attack.mitre.org/techniques/T1102/001/) · [T1105](https://attack.mitre.org/techniques/T1105/) · [T1071.001](https://attack.mitre.org/techniques/T1071/001/) · [T1041](https://attack.mitre.org/techniques/T1041/). See the [case mapping](mitre-attack.md) for what was reported, observed, or not established.
