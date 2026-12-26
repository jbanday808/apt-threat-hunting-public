# Worked hunt report: two DNS clients, one matching TLS name

**Exercise:** TRAIN-ZEEK-01. This lab uses synthetic Zeek logs, documentation IPs and reserved example domains. It is not evidence for a real incident or for the [Poisoned Source proactive hunt](../training-hunt-report.md).

**Result at a glance:** Two clients looked up the target name, and two connected to the same IP. Only one connection showed the **target hostname**. The other client requested a different name at that IP. Follow the steps below to reproduce the finding.

**What is Zeek?** Zeek is a network analysis tool that turns packet traffic into readable connection and protocol records. For example, an analyst can review which recorded hostnames a computer looked up. Network records alone do not prove that malware ran.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## Question, scope and method

**Question:** Did both clients contact the named host, or did a shared IP make two different services look like the same thing?

| Item | Lab scope |
| --- | --- |
| Source | Six bundled [Zeek JSON logs](../zeek/synthetic/) from one simulated sensor |
| Event window | January 1, 2026, **12:00:00 inclusive to 12:00:05 exclusive UTC** |
| Lookup | One training domain, IPv4 address and file SHA-256; no real campaign indicators |
| Tools | Bash, Python 3.9+ and `jq` 1.6+. No tenant, live capture or network requests are needed. |
| Limits | No endpoint, identity, mobile-device management or production data |

If you have not cloned the repo, follow the [Windows setup](../setup-guide.md#1-set-up-the-files-on-windows), then open an approved Bash shell in the repository root. Run the following blocks in the **same shell**. They read the fixture files and put output in a temporary folder.

## 1. Prepare the training lookup

```bash
H="$PWD/threat-hunt/APT29"
LOGS="$H/zeek/synthetic"
WORK=$(mktemp -d)
START=1767268800
END=1767268805
python3 "$H/iocs/prepare.py" training --format json > "$WORK/iocs.json"
jq -r '.[].type' "$WORK/iocs.json" | sort | uniq -c
```

**What it does:** Sets paths and the time window, then prepares and counts the synthetic indicators.

**Checkpoint:** One `domain`, one `ipv4`, one `sha256`. If the pack does not load, verify you are in the repository root and that the prerequisites are installed. Do not substitute Poisoned Source or CaptiveCrunch for the training pack.

## 2. Check coverage before matching

```bash
for log in dns conn ssl http files x509; do
  printf '%s ' "$log"
  jq -rs --argjson start "$START" --argjson end "$END" \
    'map(select(.ts >= $start and .ts < $end)) | length' "$LOGS/$log.log"
done
```

**What it does:** Counts in-window events for each Zeek log to establish what was available.

**Checkpoint:** `dns 3`, `conn 5`, `ssl 1`, `http 1`, `files 1`, `x509 1`. That is **12 source records**. If a stream or time window is missing, fix coverage before interpreting a zero.

## 3. Search by indicator type

```bash
jq -c --slurpfile intel "$WORK/iocs.json" --arg sensor TRAINING_SENSOR \
  --argjson start "$START" --argjson end "$END" -f "$H/zeek/hunt.jq" \
  "$LOGS"/{dns,conn,ssl,http,files}.log > "$WORK/matches.jsonl"
jq -rs 'group_by(.field)[] | [.[0].field,length] | @tsv' "$WORK/matches.jsonl"
```

**What it does:** Runs the saved matcher against the local training logs and summarizes the results by field.

| Field | Expected matches |
| --- | ---: |
| DNS question | 2 |
| DNS answer | 3 |
| Connection destination | 2 |
| TLS server name | 1 |
| File SHA-256 | 1 |
| HTTP host | 0 |

**Checkpoint:** **9 field matches**, not nine events or visits. One DNS record can match both the question and the answer. The similarly named HTTP host does not match the exact training domain.

## 4. Follow one piece of evidence at a time

**Start with DNS:** Note which client asked the question and what IP the resolver returned. Do not carry the DNS connection ID into the web connection; it identifies the DNS exchange.

```bash
jq -c '{ts,uid,client:."id.orig_h",query,answers}' "$LOGS/dns.log"
```

**What it does:** Displays DNS time, connection identifier, client, query, and answers for review.

**Check the TLS connection and certificate:** `CTlsA01` is the web connection ID. Confirm the client, the recorded hostname, and that TLS was established. Then use the certificate fingerprint to find the certificate record.

```bash
jq -c 'select(.uid == "CTlsA01")' "$LOGS"/{conn,ssl}.log
FP=$(jq -er 'select(.uid == "CTlsA01") | .cert_chain_fps[0]' "$LOGS/ssl.log")
jq -c --arg fp "$FP" 'select(.fingerprint == $fp)' "$LOGS/x509.log"
```

**What it does:** Uses a connection ID and certificate fingerprint to link TLS records to certificate details.

**Check the other connection and its file:** `CHttpB01` requested a different name. Read its response file ID from `resp_fuids`, then follow it to the file record.

```bash
jq -c 'select(.uid == "CHttpB01")' "$LOGS"/{conn,http}.log
FUID=$(jq -er 'select(.uid == "CHttpB01") | .resp_fuids[0]' "$LOGS/http.log")
jq -c --arg f "$FUID" 'select(.fuid == $f) | {fuid,sha256,seen_bytes,missing_bytes}' "$LOGS/files.log"
```

**What it does:** Links connection and HTTP records to the matching file entry and shows its checksum and captured byte counts.

**Checkpoint:** TLS names `portal.travel.example`; HTTP names `not-portal.travel.example`; both use `203.0.113.80` in the fixture. The file record is `FStatus01`, with **39 bytes seen** and **0 missing bytes**. A certificate fingerprint is not a file hash, and the file hash does not prove execution.

## Timeline (UTC, synthetic)

| Time | Evidence | What you can say |
| --- | --- | --- |
| 12:00:00 and 12:00:01 | `dns:CDnsA01`, `dns:CDnsB01` | Both clients asked for the training name and received the same IP. A DNS reply alone does not show a connection or visit. |
| 12:00:02.015 | `conn/ssl:CTlsA01` | Client `.10` completed a TLS handshake naming the training host. The certificate record links by fingerprint; no decrypted URL or page is visible. |
| 12:00:03 | `dns:CDnsB02` | Client `.20` also resolved the lookalike name to the same IP. The IP matches, but the hostname does not. |
| 12:00:04.015 | `conn/http:CHttpB01` | Client `.20` requested the other hostname and got an HTTP 200 response. This does not establish a visit to the training hostname. |
| 12:00:04.035 | `files:FStatus01` | The HTTP response file ID links to the benign 39-byte status page. No record in this lab shows whether it ran on the endpoint. |

## IR decision, mitigation and handoff

**Close the exercise only.** No incident was declared, no accounts or devices were restricted, and no recovery was claimed. The exercise demonstrates why a shared IP needs hostname and event context before escalation.

**Copy-ready turnover:** “Between 12:00:00 and 12:00:05 UTC on January 1, 2026, the training sensor recorded 12 events and 9 matching fields. Both clients used the shared IP, but only `CTlsA01` showed the exact training hostname. `CHttpB01` used a different HTTP hostname. No endpoint execution, account impact, or real-world exposure was assessed.”

For an authorized hunt, pass the UTC window, native evidence IDs and missing sources to the next analyst using the [turnover checklist](hunt-validation-checklist.md#4-conducting-a-good-turnover). Corroborated unauthorized activity belongs in the [incident response workflow](../../../incident-response/APT29/incident-response-and-mitigation.md), not in this lab report.

[Full Zeek command reference](../zeek/commands.md) · [Equivalent SPL and KQL](../../../detection-engineering/APT29/queries/README.md) · [Training PowerPoint](../deliverables/APT29_Training_Hunt_Readout.pptx)
