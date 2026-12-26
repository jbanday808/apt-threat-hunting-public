# Zeek logs for the APT29 hunt

**Follow the evidence in this order:** DNS lookup → connection → hostname → certificate or file, if recorded. A DNS reply is not a visit, and a network observation is not proof of compromise.

- **Authorized Poisoned Source hunt:** Start with the [proactive Zeek workflow](../zeek-lab-report.md) to verify mobile coverage and run the appropriate queries. The public-source review is complete; internal log validation is pending.
- **Practice offline:** Follow the steps below. These [synthetic Zeek logs](synthetic/) use reserved names and documentation IP addresses. No live capture, tenant, or connection to a destination is required.

**What is Zeek?** Zeek is a network analysis tool that turns packet traffic into readable connection and protocol records. For example, an analyst can review which recorded hostnames a computer looked up. Network records alone do not prove that malware ran.

**What is a PCAP?** A PCAP (packet capture) is a saved record of network traffic. For example, an analyst can examine a recorded web connection without contacting the original website again. It only shows traffic captured within the recorded scope.

## Which file answers which question?

| File | Question and fields | Important limit |
| --- | --- | --- |
| [`dns.log`](synthetic/dns.log) | What name did the client ask for, and what did the resolver return? Read `query`, `answers` and `id.orig_h`. | `id.resp_h` here is the DNS resolver, not the web destination. |
| [`conn.log`](synthetic/conn.log) | Did the same client connect to an answer IP? Read addresses, ports, `ts`, `uid` and `conn_state`. | A shared IP does not identify a site. Connection state is not an HTTP status or firewall policy verdict. |
| [`ssl.log`](synthetic/ssl.log) | What hostname did the TLS client name, if visible? Match the web UID; check `server_name` and `established`. | An established TLS session does not reveal the page or show that a user signed in. Encrypted Client Hello can hide the intended name. |
| [`http.log`](synthetic/http.log) | What HTTP host and path were requested, and what was the reply? Read `host`, `uri`, `status_code` and `resp_fuids`. | A passive sensor normally cannot read these fields inside encrypted HTTPS. A `200` does not show file execution. |
| [`x509.log`](synthetic/x509.log) | Which certificate record matches the fingerprint from `ssl.log`? | A certificate fingerprint is not a file hash. Certificates can be shared or unavailable to a passive sensor. |
| [`files.log`](synthetic/files.log) | Which file record matches an HTTP response file ID? Read `fuid`, `sha256`, `seen_bytes` and `missing_bytes`. | A missing hash is a coverage limit; a matching hash does not establish execution. |

## Try it offline

### 1. Open the sample logs and check the time window

Use **Bash** and **jq**. On Windows, use an approved Bash environment such as WSL. If you need to clone the repo, follow the [Windows setup](../setup-guide.md#1-set-up-the-files-on-windows), then open Bash in the repository root, the folder containing `hunts`. Run each block below in the **same shell**.

```bash
jq --version
LOGS="$PWD/threat-hunt/APT29/zeek/synthetic"
START=1767268800
END=1767268805

in_window() {
  jq -c --argjson start "$START" --argjson end "$END" \
    'select(.ts >= $start and .ts < $end)' "$@"
}
```

**What it does:** Checks `jq`, sets the synthetic log path and time bounds, and defines a helper that selects rows in the window.

The helper only reads the fixture logs. It keeps events from **January 1, 2026, 12:00:00 inclusive to 12:00:05 exclusive UTC**. Check the count before searching:

```bash
for log in dns conn ssl http files x509; do
  printf '%s ' "$log"
  in_window "$LOGS/$log.log" | wc -l
done
```

**What it does:** Counts records inside the training window for each log type.

**Expected:** DNS 3, connection 5, TLS 1, HTTP 1, files 1, certificates 1 (**12 events**). If the count is wrong, check for path, parse or time-window errors before proceeding.

### 2. Find the exact DNS question

```bash
in_window "$LOGS/dns.log" |
  jq -c 'select((.query // "" | ascii_downcase | rtrimstr(".")) == "portal.travel.example")
         | {ts, client:."id.orig_h", uid, query, answers}'
```

**What it does:** Finds the exact example DNS name after normalizing case and removing a trailing dot.

**Expected:** `192.0.2.10` and `192.0.2.20` both asked for `portal.travel.example`. The resolver returned `203.0.113.80`. The exact match excludes `not-portal.travel.example`. This is evidence of a lookup, not a visit.

### 3. Find the web connections to that IP

```bash
in_window "$LOGS/conn.log" |
  jq -c 'select(."id.resp_h" == "203.0.113.80")
         | {ts, client:."id.orig_h", uid, port:."id.resp_p", service, conn_state}'
```

**What it does:** Finds connections to the example IP and shows the port and connection state.

**Expected:** `CTlsA01` for client `.10` and `CHttpB01` for client `.20`. Match by **client, answer IP, sensor and time** first. Then take the **web connection’s UID** to the next step. The DNS exchange UID is different.

### 4. Verify which hostname each connection used

```bash
in_window "$LOGS/ssl.log" |
  jq -c 'select(.uid == "CTlsA01") | {uid, server_name, established}'
in_window "$LOGS/http.log" |
  jq -c 'select(.uid == "CHttpB01") | {uid, host, uri, status_code, resp_fuids}'
```

**What it does:** Finds the example TLS and HTTP sessions by their connection identifiers.

**Expected:** `.10` completed a TLS handshake naming `portal.travel.example`. `.20` requested `not-portal.travel.example` over HTTP and received status `200`. Both connected to the same IP, but only one connection shows the exact training hostname.

### 5. Follow the certificate and file IDs

```bash
FP=$(in_window "$LOGS/ssl.log" |
  jq -er 'select(.uid == "CTlsA01") | .cert_chain_fps[0]')
in_window "$LOGS/x509.log" |
  jq -c --arg fp "$FP" 'select(.fingerprint == $fp)
                       | {fingerprint, issuer:."certificate.issuer"}'

FUID=$(in_window "$LOGS/http.log" |
  jq -er 'select(.uid == "CHttpB01") | .resp_fuids[0]')
in_window "$LOGS/files.log" |
  jq -c --arg f "$FUID" 'select(.fuid == $f) | {fuid, sha256, seen_bytes, missing_bytes}'
```

**What it does:** Links the TLS record to a certificate and the HTTP record to its associated file.

**Expected:** The certificate issuer is `Training CA`. The HTTP response file is `FStatus01`: **39 bytes observed**, **0 missing**. Keep the certificate fingerprint and the file SHA-256 separate. Nothing here shows that the file executed.

### 6. Write the narrow finding

> Two clients looked up the training hostname and contacted its shared IP. Only `CTlsA01` showed that hostname. `CHttpB01` requested a different name. The lab has no endpoint or identity evidence of execution or compromise.

Use the [synthetic lab report](../reference/synthetic-zeek-lab-report.md) to reproduce all **9 matching fields** or review the full timeline. For SIEM practice, use the [Splunk and Sentinel equivalents](../../../detection-engineering/APT29/queries/README.md). A field match count is not a visit or device count.

## Apply the pivot to authorized logs

1. **Pick one route.** For [Poisoned Source](../zeek-lab-report.md), verify mobile DNS and web visibility first. For [CaptiveCrunch](../iocs/README.md), use Zeek to corroborate a network lead, then check authorized Defender and Entra evidence. Zeek alone cannot establish device-code authentication or mailbox access. The cited Crop Up sighting does not provide a campaign-specific indicator set.
2. **Check coverage and mapping.** Verify the sensor and UTC window with a known original event. Confirm DHCP, NAT or VPN mappings at the event time. Off-network mobile and encrypted traffic may not be visible. Use `capture_loss.log` where available, and remember `notice.log` only reflects the policies enabled.
3. **Use the right file format.** The examples above read JSON Lines. For native tab-separated Zeek files, see the [zeek-cut examples](commands.md#5-optional-inspect-native-zeek-tsv-not-json). For reading an already authorized capture, use the [offline PCAP steps](commands.md#6-optional-produce-logs-from-an-already-authorized-pcap). Do not start a live capture or visit, resolve, or probe indicator destinations.
4. **Document the result.** Save the sensor, UTC dates, original UIDs/file IDs, observed fields and missing coverage in the approved case system. Do not upload raw logs to GitHub. If required traffic was not visible, say **inconclusive** for that route, not “no matches.”

[Zeek log reference](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html) · [Telemetry and coverage checklist](../reference/telemetry-and-log-sources.md#start-here) · [Proactive hunt playbook](../proactive-hunt-playbook.md)
