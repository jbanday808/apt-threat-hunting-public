# TheHive-style hunt report: ClearFake ClickFix / ACR-Amatera

**Category:** [**CAT 0: Training and Exercises**](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=52), used as a lab label for this offline review of a published infection capture. **Investigative finding:** Network contact with reported ClearFake infrastructure was corroborated; host installation and production impact were not established. [CAT 7: Malicious Logic](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=53) requires evidence of installation; the packet evidence did not establish that threshold. No incident severity or threat-actor attribution was assigned.

**Summary:** On **December 20, 2026 HST (December 21 UTC)**, the **Cyber Threat Hunter** verified that client `10.11.13.128` in the November 13 Windows training capture contacted the reported ClearFake delivery host `d8815f-0edc4e94-b0180ec9a046a1e0b.palegrove[.]cc` and established **six TLS sessions to five reported follow-on hostnames**. Suricata recorded **one delivery alert and six follow-on alerts**, with **zero alerts** on the nonmatching GitLab TLS control. Endpoint execution and credential theft were not confirmed. The hunt was documented as **CAT 0: Training and Exercises**.

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

**Why it matters:** The published packet capture corroborated contact with reported infrastructure. It did not establish that malware was installed or that credentials were stolen on a local or production computer.

## The 5 Ws

- **Who:** The Cyber Threat Hunter reviewed the published capture. The primary client was `10.11.13.128`, an address in that training capture. No person, endpoint process, or adversary was identified independently.
- **What:** Verified an HTTP-to-HTTPS redirect, correlated DNS/TLS and connection records for reported infrastructure, and tested two exact-hostname Suricata rules with a positive and a nonmatching control.
- **When:** Capture scope: **November 13, 2026, 22:40:54.349587–22:47:26.160508 UTC** (approximately **12:40:54–12:47:26 p.m. HST**). Analysis took place December 20 HST. All event times below are UTC on November 13.
- **Where:** A [published third-party Windows infection capture](https://www.malware-traffic-analysis.net/2026/11/13/index.html), analyzed offline with Zeek, Wireshark, and Suricata on Kali. No production network, live domain, or independent Windows endpoint logs were examined.
- **Why:** Determine whether the same client contacted the reported delivery and follow-on infrastructure, then check whether two case-scoped signatures reproduced those observations.

## Evidence and limits

**See the figures at the investigation steps:** [Redirect and file ID](../../threat-hunt/clearfake-amatera/README.md#step-3-verify-the-gitlab-redirect-in-zeek-and-wireshark) · [Delivery-side connection](../../threat-hunt/clearfake-amatera/README.md#step-4-corroborate-delivery-side-contact) · [Follow-on sessions](../../threat-hunt/clearfake-amatera/README.md#step-5-hunt-the-five-reported-follow-on-hostnames) · [Suricata validation](../../threat-hunt/clearfake-amatera/README.md#step-6-validate-the-suricata-rules-on-the-full-capture)

| Check | What was found | What it means / limitations |
| --- | --- | --- |
| Capture identity | **51,294 packets**. Locally recorded extracted-PCAP SHA-256: `0afce482ca8fbea1d2862541aeceeec53f0bfb0b8ceaecb0ed51c14d16f9ecba`. | This is a checksum of the reviewed file, not independent publisher authentication. |
| Plaintext redirect | Wireshark **frame 217** showed a **301** redirect to HTTPS on the same GitLab raw-file path. The client advertised a PowerShell 5.1 User-Agent. Zeek matched the **167-byte HTML response** to the file record by file ID. | The User-Agent does not identify the actual process. The redirect body was not a malware download. |
| Delivery-side contact | DNS resolved the [reported hostname](https://threatfox.abuse.ch/ioc/2052962/) and the same client established TLS to a returned IP. Zeek recorded **6,559,210 responder bytes** on that connection. | Neither the encrypted path nor the identity of the transferred content is established by the byte count. |
| Follow-on contact | **Six established TLS sessions to five reported hostnames** from the same client. Zeek counted **27,127 client-to-server bytes** and **12,073,172 server-to-client bytes** across the six sessions. | A hostname match corroborates contact; encrypted traffic and byte direction do not independently prove C2 tasking or exfiltration. |
| Detection test | **SID 9002101: 1 alert; SID 9002102: 6 alerts** on the full capture. **0 alerts** from either rule on the nonmatching GitLab TLS stream (**262 packets**). | One positive and one nonmatching control do not establish a general false-positive rate or family-wide coverage. |

**Evidence timeline:**

1. **22:43:04–22:43:06:** GitLab plaintext request, frame 217 redirect, and a separate established TLS session to GitLab.
2. **22:43:25–22:43:27:** DNS and established TLS to the reported delivery hostname. The GitLab and delivery-side connections overlapped by about **103 seconds**, so ordering does not prove that one action completed and launched the next.
3. **22:44:50–22:45:27:** Six follow-on TLS sessions began while the delivery-side flow was still open. Later reputation checks were supporting context, not packet evidence.

**Disposition:** Scoped offline hunt closed. **High confidence** in the observed redirect, hostname matches, and replay counts for these two inputs. The packet capture did not establish process execution, persistence, credential collection, or exfiltration. The [MITRE ATT&CK mapping](../../threat-hunt/clearfake-amatera/reports/mitre-attack.md) separates observed behavior from reported or unverified techniques.

**Next action:** If an authorized environment produces a comparable hit, verify DNS and TLS coverage for that host and time. Request relevant EDR or process-creation records and PowerShell logging, if available, to establish the actual process. Escalate corroborated endpoint activity through the approved incident response process. Do not block an entire shared service or CDN IP from a hostname correlation alone.

**Handoff:** “One training client contacted the reported delivery hostname and five follow-on hostnames. The clean replay returned seven alerts; the nonmatching control returned zero. The PCAP corroborates contact, not execution or credential theft.”

[Hunt walkthrough](../../threat-hunt/clearfake-amatera/README.md) · [MITRE ATT&CK mapping](../../threat-hunt/clearfake-amatera/reports/mitre-attack.md) · [Suricata rules](../../detection-engineering/clearfake-amatera/rules/clearfake-hunt.rules)
