# Zeek logs for the APT29 hunt

**Start with `dns.log` to find who looked up a name. Use `conn.log` and `ssl.log` to see whether the same client connected and which name it requested during TLS.** The [sample logs](synthetic/) are hand-authored Zeek 8 JSON Lines examples with selected fields, documentation IP addresses, and reserved `.example` names. They are not packet captures, campaign IOCs, or findings from an internal hunt.

For the full sequence use the [Zeek command sheet](commands.md): verify coverage, compare one indicator pack, then follow the connection, file, or certificate ID. Optional sections cover native TSV and reading an already authorized capture. The [Splunk and Sentinel equivalents](../queries/README.md) use the same three-value training lookup and expected results.

| Log | What to look for | What it does not prove |
| --- | --- | --- |
| [`dns.log`](synthetic/dns.log) | `query`, `rcode_name`, and `answers` for the client (`id.orig_h`) at `ts`. `id.resp_h` is the DNS server, not the web destination. | A lookup or answer is not a visit. A shared resolver may hide the client. |
| [`conn.log`](synthetic/conn.log) | Connections from that client to an answer IP or published IP: time, ports, `uid`, `conn_state`, and bytes in each direction. | A connection to a shared IP does not identify a site. `SF` is not an HTTP success or firewall verdict. |
| [`ssl.log`](synthetic/ssl.log) | On the connection `uid`, compare `server_name` (SNI) and `established`. | A handshake does not reveal the URL, page content, or sign-in. Encrypted Client Hello can hide the intended name. |
| [`http.log`](synthetic/http.log) | When HTTP is visible, check `host`, `method`, `uri`, `status_code`, and `resp_fuids` for the response files. | Ordinary encrypted HTTPS does not expose these fields to a passive sensor. A `200` is not execution. |
| [`files.log`](synthetic/files.log) | Match an HTTP `resp_fuids` entry to `fuid`. Compare `sha256` to a **file** IOC only when hashing was enabled and the file was fully observed. | No hash is a coverage gap, not a clean file. A matching hash does not prove execution on the device. |
| [`x509.log`](synthetic/x509.log) | Match a visible TLS `cert_chain_fps` entry to `fingerprint` for the certificate subject, issuer, and names. | This is a certificate fingerprint, not a payload hash. Certificates can be shared, and passive TLS 1.3 monitoring may not see them. |

## Try it offline

From the repository root in Bash with `jq`, inspect the five seconds starting **2026-01-01 12:00:00 UTC**. The first search matches an exact DNS name; a substring search would also pick up `not-portal.travel.example`.

```bash
cd hunts/APT29/zeek/synthetic
jq -r --arg host 'portal.travel.example' '
  select((.query // "" | ascii_downcase | rtrimstr(".")) == $host)
  | [.["id.orig_h"], .uid, .rcode_name, (.answers // [] | join(","))] | @tsv' dns.log

jq -r --arg ip '203.0.113.80' '
  select(.["id.resp_h"] == $ip)
  | [.["id.orig_h"], .uid, .["id.resp_p"], .service, .conn_state] | @tsv' conn.log
```

**Expected:** Both `192.0.2.10` and `192.0.2.20` resolved the name to `203.0.113.80` and connected to that IP. DNS and web traffic have **different UIDs**: use client, answer IP, sensor, and time to find candidate connections. Then use each *web connection's* UID to check the hostname:

```bash
jq -r 'select(.uid == "CTlsA01") | [.server_name, .established, .cert_chain_fps[0]] | @tsv' ssl.log
leaf=$(jq -r 'select(.uid == "CTlsA01") | .cert_chain_fps[0]' ssl.log)
jq -r --arg fp "$leaf" 'select(.fingerprint == $fp) | .["certificate.issuer"]' x509.log

jq -r 'select(.uid == "CHttpB01") | [.host, .uri, .status_code, .resp_fuids[0]] | @tsv' http.log
jq 'select(.fuid == "FStatus01") | {mime_type, seen_bytes, sha256}' files.log
```

Only `.10` has an established TLS handshake naming `portal.travel.example`; its certificate fingerprint points to the `Training CA` issuer in `x509.log`. For `.20`, the only observed web request names a **different host** at the same IP. It returned a 39-byte status page (`FStatus01`). Counting both clients as visits to the original name would overstate the evidence.

## Apply the pivot to authorized logs

For [Poisoned Source](../iocs/poisoned-source.md), start with mobile DNS and web exposure. Verify the sensor saw the device's route during the campaign window; off-network traffic or encrypted DNS can leave gaps. For [CaptiveCrunch](../iocs/README.md), use Zeek to corroborate a network or file lead, then check Defender process history and Entra sign-in records. Zeek cannot establish device-code authentication or mailbox access. The Crop Up sighting has no published indicator set in the [hunt report](../public-threat-hunt-2026-12-06.md).

Use one campaign's defanged list at a time. Set `--arg host` or `--arg ip` to an approved value, replacing `[.]` with `.` **only for offline comparison**. Never visit, resolve, or probe a destination. The commands above read JSON; for Zeek's default tab-separated logs, select the same fields with `zeek-cut`.

Verify the UTC window with a known-good event and check DHCP, NAT, or VPN mappings before naming a device. Where available, `capture_loss.log` helps identify sensor gaps; `notice.log` reflects enabled alert policies, not all matching traffic. Keep real logs in the approved evidence store. See the [coverage checklist](../telemetry-and-log-sources.md#start-here) and [Zeek log reference](https://docs.zeek.org/en/current/reference/zeekscript/log-files.html).
