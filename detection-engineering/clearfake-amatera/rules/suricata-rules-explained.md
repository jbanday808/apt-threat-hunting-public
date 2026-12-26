# ClearFake Suricata rules: line-by-line explanation

[Hunt walkthrough](../../../threat-hunt/clearfake-amatera/README.md#step-6-validate-the-suricata-rules-on-the-full-capture) · [Tested rule file](clearfake-hunt.rules) · [Incident report](../../../incident-response/clearfake-amatera/incident-report.md)

Each active line beginning with `alert` is one complete rule. The `#` lines in the rule file are comments and do not affect matching. The parts before the parentheses set **what traffic to inspect**. The semicolon-separated options inside them set **what has to match** and **what the alert says**. Both rules are **alert-only** and were tested with Suricata 8.0.4.

**What is Suricata?** Suricata is a network security tool that checks recorded or live authorized traffic against detection rules. For example, a rule may flag a recorded connection to a reported suspicious hostname. A rule match is a detection lead, not proof of successful compromise.

## Line 1: Reported delivery hostname (SID 9002101)

~~~text
alert tls any any -> any any (msg:"LAB ClearFake reported delivery hostname"; tls.sni; content:"d8815f-0edc4e94-b0180ec9a046a1e0b.palegrove.cc"; nocase; startswith; endswith; sid:9002101; rev:1;)
~~~

| Part | What it does |
| --- | --- |
| `alert` | Generates an alert. It does not block or reset the connection. |
| `tls` | Applies to traffic Suricata recognizes as TLS. The rule is not restricted to port 443. |
| `any any -> any any` | In order: any source IP, any source port, then any destination IP and any destination port. The arrow sets the direction; it does not imply the destination is outside the network. |
| `msg:"LAB ClearFake reported delivery hostname"` | Sets the descriptive text shown with the alert. It does not affect matching. |
| `tls.sni` | Selects the hostname the client advertises in the TLS Client Hello. The next match is in that hostname field, not a DNS record, certificate field, URL path, or encrypted payload. |
| `content:"d8815f-0edc4e94-b0180ec9a046a1e0b.palegrove.cc"` | Looks for this literal hostname in the selected SNI field. It is the case-reported delivery hostname. |
| `nocase` | Ignores capitalization for the literal match. |
| `startswith` | Requires the match to begin at the first character of the SNI field. |
| `endswith` | Requires the match to end at the last character. Together, the two checks exclude a longer name with a prefix or suffix. |
| `sid:9002101` | Gives this rule a unique local signature ID for counting its alerts. |
| `rev:1` | Marks this as the first revision of the rule. Increment the revision when you change its logic. |

## Line 2: Five reported follow-on hostnames (SID 9002102)

~~~text
alert tls any any -> any any (msg:"LAB ClearFake reported follow-on hostname"; tls.sni; pcre:"/^(brunchusher\.global|socket\.hollowick\.cc|edge\.wickenfell\.cc|we\.datanode\.in\.net|reg\.datanode\.in\.net)$/i"; sid:9002102; rev:1;)
~~~

| Part | What it does |
| --- | --- |
| `alert tls any any -> any any` | Uses the same alert action, TLS protocol, and unrestricted IP and port fields as Line 1. |
| `msg:"LAB ClearFake reported follow-on hostname"` | Distinguishes the follow-on alert from the delivery-hostname alert. |
| `tls.sni` | Applies the next match to the advertised TLS hostname, just as in Line 1. |
| `pcre:"/…/i"` | Uses a regular expression, a text pattern, to test one hostname against five alternatives. The slashes enclose the pattern and the final `i` ignores capitalization. |
| `^` and `$` | Anchor the pattern at the start and end of the hostname, so the rule does not match a longer name containing one of the listed names. |
| `(…\|…)` | The parentheses group the five alternatives; each vertical bar means **or**. Only one exact hostname needs to match. |
| Escaped dots: `\.` | A backslash makes the dot literal. Without it, a dot in the regular expression could match another character. |
| `sid:9002102` | Gives the follow-on rule its own ID, separate from Line 1, so its alerts can be counted independently. |
| `rev:1` | Marks this as the first revision of the follow-on rule. |

The five alternatives are `brunchusher[.]global`, `socket.hollowick[.]cc`, `edge.wickenfell[.]cc`, `we.datanode.in[.]net`, and `reg.datanode.in[.]net`. They are exact names in this rule, not wildcard domains or instructions to visit them.

## What the tests established

| Input | Packets read | SID 9002101 | SID 9002102 |
| --- | ---: | ---: | ---: |
| Published ClearFake training capture | 51,294 | 1 | 6 |
| Nonmatching GitLab TLS control, stream 52 | 262 | 0 | 0 |

**Interpretation:** An alert means Suricata saw a matching hostname in visible SNI. It does **not** establish that the TLS handshake finished, that a specific file was transferred, that anything ran, or that credentials were stolen. Use Zeek or Wireshark to corroborate the traffic. If SNI is absent or encrypted, these rules cannot match it. The two tests validate this case and one comparison input, not broad Amatera coverage or a general false-positive rate.

**Suricata references:** [Rule structure](https://docs.suricata.io/en/suricata-8.0.4/rules/intro.html) · [TLS SNI](https://docs.suricata.io/en/suricata-8.0.4/rules/tls-keywords.html#tls-sni) · [Content match and regular expressions](https://docs.suricata.io/en/suricata-8.0.4/rules/payload-keywords.html) · [Rule metadata](https://docs.suricata.io/en/suricata-8.0.4/rules/meta.html)
