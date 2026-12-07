# Input: one native Zeek JSON object per line, filenames as in the log directory.
def candidate($field; $kind; $value):
  select($value | type == "string" and length > 0)
  | {field: $field, type: $kind, indicator: ($value | ascii_downcase
      | if $field == "http.host" then sub(":[0-9]+$"; "") else . end
      | if $kind == "domain" then rtrimstr(".") else . end)};

def candidates($log):
  if $log == "dns" then
    candidate("dns.query"; "domain"; .query),
    (.answers[]? | candidate("dns.answer"; (if test("^[0-9]+(\\.[0-9]+){3}$") then "ipv4" else "domain" end); .))
  elif $log == "conn" then candidate("conn.responder"; "ipv4"; .["id.resp_h"])
  elif $log == "ssl" then candidate("ssl.sni"; "domain"; .server_name)
  elif $log == "http" then candidate("http.host"; "domain"; .host)
  elif $log == "files" then candidate("files.sha256"; "sha256"; .sha256)
  else empty end;

if (.ts | type) != "number" then error("expected numeric Zeek ts in " + input_filename) else . end
| select(.ts >= $start and .ts < $end)
| . as $event
| (input_filename | split("/")[-1] | rtrimstr(".log")) as $log
| candidates($log) as $hit
| $intel[0][] | select(.type == $hit.type and .indicator == $hit.indicator)
| {ts: $event.ts, sensor: $sensor, log: $log, uid: $event.uid, fuid: $event.fuid,
   src: $event["id.orig_h"], dst: $event["id.resp_h"], campaign, context} + $hit
