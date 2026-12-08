# Worked hunt report: two DNS clients, one matching TLS name

**Hunt ID:** TRAIN-ZEEK-01 | **Type:** synthetic exercise, not an incident | **Exercise result:** One client’s recorded TLS server name matched the training hostname. No real exposure or impact was assessed. **Decision requested:** approve a scoped coverage check, not blocking or device isolation. [Leadership readout (.pptx)](APT29_Training_Hunt_Readout.pptx)

## Question, scope and method

Did both fictional clients contact the **named** host, or did an IP-only match group unrelated services together? Examined the six bundled [Zeek JSON logs](zeek/synthetic/) from `TRAINING_SENSOR`, January 1, 2026 **12:00:00 inclusive to 12:00:05 exclusive UTC**, using the separate three-value training lookup. There are 12 source records. [Reproduction commands](zeek/commands.md) and [equivalent SPL/KQL](queries/README.md) identify 9 matching **fields**, not 9 visits. The two real campaign inventories are not evidence in this exercise. There is no identity, endpoint, MDM or production data.

## Timeline (UTC, synthetic)

| Event time | Native reference | Observation and limit |
| --- | --- | --- |
| 12:00:00 and 12:00:01 | `dns:CDnsA01`, `dns:CDnsB01` | `.10` and `.20` queried `portal.travel.example`; both got `203.0.113.80`. An answer alone does not establish a visit. |
| 12:00:02.015 | `conn/ssl:CTlsA01` | `.10` completed a TLS handshake naming the training host. The leaf fingerprint resolves to a `Training CA` certificate in `x509`. No decrypted URI or page is present. |
| 12:00:03 | `dns:CDnsB02` | `.20` also resolved `not-portal.travel.example` to the same IP. It matches the address, not the exact domain. |
| 12:00:04.015 | `conn/http:CHttpB01` | `.20` requested `/status.html` from the **other** name and received HTTP 200. This observed request does not corroborate a visit to `portal.travel.example`. |
| 12:00:04.035 | `files:FStatus01` | The response FUID links to the benign 39-byte status page. The exercise hash matches the file, **not** a certificate. No execution evidence exists. |

**Finding:** Two clients resolved the training name, two contacted the shared IP, **one** had matching TLS SNI. Confidence is high in that narrow observation because the native connection identifiers and protocol fields agree; the logs are from one sensor, not independent evidence of device compromise. There is no basis to count compromised devices, identify a person, name an attacker, or claim stolen data.

## IR decision, mitigation and handoff

No incident was declared or severity assigned. No accounts were restricted and no devices were isolated. There is no recovery claim. The following are **proposals** for a future authorized hunt, not actions performed:

| Proposed owner and checkpoint | Action | Acceptance evidence |
| --- | --- | --- |
| Network + Mobile, at scope approval | Verify retention and mobile routes, including cellular/per-app VPN; document gaps. | Known-good native event reproduced in each covered path, with UTC window and exclusions. |
| SOC + Identity, next shift after coverage is verified | Investigate any actual matched device using independent MTD/EDR/Entra data; review the competing hostname. | Stable device mapping plus native event IDs or a documented reason linkage is unresolved. |
| Incident lead, immediately on corroborated unauthorized activity | Decide severity and targeted response under the [IR playbook](incident-response-and-mitigation.md). | Decision, authorizer, verification and next UTC update in the restricted case. |

**Close the exercise only.** An internal hunt would require authorization, original logs, dated patch posture, and a named decision owner. See the [separate fictional confirmed identity case](example-incident-report.md) for an example of a report with actual response actions in its scenario.
