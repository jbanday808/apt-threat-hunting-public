# Work an APT29 lead with Zeek, offline

**Quick route:** Use the training data below, confirm the five-second window contains 12 records, then follow one matching connection or file ID. The result belongs to the lab, not the public-source hunt.

Use Bash, Python 3.9+, and `jq` 1.6+. Start at the repository root and keep the same shell for steps 1-4. Zeek itself is only needed for a retained capture or Zeek TSV files. Do not start a live capture or contact an indicator.

**What is Zeek?** Zeek is a network analysis tool that turns packet traffic into readable connection and protocol records. For example, an analyst can review which recorded hostnames a computer looked up. Network records alone do not prove that malware ran.

**Why these commands matter:** The commands examine available captures and logs in an authorized environment. For example, a count of DNS records can show whether that source is present before an indicator search.

## 1. Select the input and a single IOC pack

```bash
set -euo pipefail
umask 077
H="$PWD/threat-hunt/APT29"
LOGS="$H/zeek/synthetic"
WORK=$(mktemp -d)
CAMPAIGN=training
SENSOR=TRAINING_SENSOR
START=1767268800
END=1767268805
python3 "$H/iocs/prepare.py" "$CAMPAIGN" --format json > "$WORK/iocs.json"
python3 "$H/iocs/prepare.py" "$CAMPAIGN" > "$WORK/apt29_hunt_iocs.csv"
jq 'group_by(.type) | map({type:.[0].type, count:length})' "$WORK/iocs.json"
```

**What it does:** Sets strict shell behavior, creates a private work folder, and prepares the training indicator files.

In training these are **one domain, one IPv4 address, one benign file SHA-256**. `START` is inclusive, `END` exclusive (Unix seconds, UTC). On authorized data, use a restricted case workspace instead of a temporary directory, one sensor/log rotation at a time, and `poisoned-source` **or** `captivecrunch`. Change all of `LOGS`, `SENSOR`, and the dates. `SENSOR` is your label for a known input directory; the script cannot discover the sensor. Never pool unlabelled sensors. Do not commit generated lookup files or results.

## 2. Prove coverage before searching

```bash
for log in dns conn ssl http files x509; do
  jq -n --arg log "$log" --argjson start "$START" --argjson end "$END" '
    reduce (inputs | select(.ts >= $start and .ts < $end)) as $r
      ({log:$log, events:0, first:null, last:null};
       .events += 1 | .first=([.first,$r.ts] | map(select(. != null)) | min)
       | .last=([.last,$r.ts] | max))' "$LOGS/$log.log"
done
```

**What it does:** Counts events and reports the earliest and latest timestamps for each log in the window.

**Fixture counts:** DNS 3, connection 5, TLS 1, HTTP 1, file 1, certificate 1. In a real case compare the oldest/latest UTC events and a known-good native record with the collected copy. A missing file, empty window, malformed JSON, or absent hash is not a negative result. Confirm rotation, dropped packets, network path, encrypted DNS, TLS visibility, and off-network mobile coverage. A certificate can be logged in an earlier rotation than its connection.

## 3. Search all typed indicators and identify the original events

```bash
jq -c --slurpfile intel "$WORK/iocs.json" --arg sensor "$SENSOR" \
  --argjson start "$START" --argjson end "$END" -f "$H/zeek/hunt.jq" \
  "$LOGS"/{dns,conn,ssl,http,files}.log > "$WORK/matches.jsonl"
jq -rs 'group_by(.field)[] | [.[0].field,length] | @tsv' "$WORK/matches.jsonl"
```

**What it does:** Compares the local training logs with the prepared indicators, then saves and groups the matches.

Expect **9 field matches**: `dns.query` 2, `dns.answer` 3, `conn.responder` 2, `ssl.sni` 1, and `files.sha256` 1. No `http.host` matches. One DNS record can match both a name and an answer; counts are not visits, compromised assets, or unique events. For large case exports use the SIEM summaries instead of slurping all matches. Names are exact, lowercase, with a terminal dot and an HTTP host port normalized. CNAME answers can match domain IOCs. Subdomains are not implicitly trusted indicators; review explicitly sourced children separately. `x509.log` is deliberately **not** searched for payload hashes.

## 4. Follow the evidence and challenge the conclusion

```bash
jq -c 'select(.uid == "CTlsA01")' "$LOGS"/{conn,ssl}.log
FP=$(jq -er 'select(.uid == "CTlsA01") | .cert_chain_fps[0]' "$LOGS/ssl.log")
jq -c --arg fp "$FP" 'select(.fingerprint == $fp)' "$LOGS/x509.log"
jq -c 'select(.uid == "CHttpB01")' "$LOGS"/{conn,http}.log
FUID=$(jq -er 'select(.uid == "CHttpB01") | .resp_fuids[0]' "$LOGS/http.log")
jq -c --arg f "$FUID" 'select(.fuid == $f) | {fuid,sha256,seen_bytes,total_bytes,missing_bytes}' "$LOGS/files.log"
```

**What it does:** Links connection records to TLS certificates and HTTP file records using their identifiers.

For a real lead substitute the UID from step 3 and the correct sensor and rotation; select the relevant HTTP transaction or TLS record if there are several. DNS UIDs belong to connections to the **resolver**. Find candidate web connections using the client, answer IP and bounded time; verify SNI/HTTP host and confirm DHCP/VPN/NAT mappings. Look at HTTP status and `conn_state` independently. Here `.10` names the training host in TLS, `.20` requests a different name at the shared IP, and `FStatus01` is a benign 39-byte response. See the [worked report](../reference/synthetic-zeek-lab-report.md).

## 5. Optional: inspect native Zeek TSV, not JSON

Point `TSV` at a restricted directory containing **Zeek ASCII headers**, not the JSON fixtures. Check each `#fields` header before selecting columns; naming and optional fields depend on version and policy. `zeek-cut -u` renders time fields in UTC. These commands show *which fields* to review; first scope the input files to the approved rotation, then filter the event times to the case window.

```bash
TSV=/approved/case/zeek-tsv
grep '^#fields' "$TSV"/{dns,conn,ssl,http,files,x509}.log
zeek-cut -u ts uid id.orig_h id.resp_h query rcode_name answers < "$TSV/dns.log"
zeek-cut -u ts uid id.orig_h id.resp_h id.resp_p service conn_state orig_bytes resp_bytes < "$TSV/conn.log"
zeek-cut -u ts uid server_name established cert_chain_fps < "$TSV/ssl.log"
zeek-cut -u ts uid host uri method status_code resp_fuids < "$TSV/http.log"
zeek-cut -u ts fuid uid mime_type seen_bytes total_bytes missing_bytes sha256 < "$TSV/files.log"
zeek-cut -u ts fingerprint certificate.subject certificate.issuer san.dns < "$TSV/x509.log"
```

**What it does:** Checks the TSV log headers and displays selected columns from each log with UTC timestamps.

For a rotated `.gz` use, for example, `gzip -cd -- "$TSV/dns.log.gz" | zeek-cut -u ts uid query answers`. On older schemas inspect `conn_uids` or certificate file-ID fields rather than assuming these Zeek 8 names. On an existing sensor, `capture_loss.log` and `notice.log` are supplemental if enabled, not prerequisites or substitutes for evidence.

## 6. Optional: produce logs from an already authorized PCAP

Use a private working copy on an approved analysis host. This reads a file with `-r`, does not use a network interface, and does not extract or execute payloads. Keep captures and derived logs out of the repo. Use a fresh directory so Zeek cannot overwrite previous output.

```bash
PCAP=/approved/case/evidence/capture.pcap
CASE=/approved/case/derived
OUT=$(mktemp -d "$CASE/zeek.XXXXXXXX")
zeek --version
sha256sum -- "$PCAP"
(cd "$OUT" && zeek -r "$PCAP" LogAscii::use_json=T "$H/zeek/sha256.zeek")
ls -1 -- "$OUT"
```

**What it does:** Checksums the approved packet capture, runs Zeek against it offline, and lists the derived logs.

Record capture hash, custodian, Zeek version, script version, sensor vantage point, actual filenames, and any parse/loss warnings. The optional [SHA-256 policy](sha256.zeek) hashes only bytes the file analyzer sees; it does not decrypt TLS. If a protocol was absent there may be no corresponding log. Repeat steps 1-4 for the available streams with their dates, recording omissions. Never use a missing stream to declare the device clean.
