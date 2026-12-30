# Detailed correlation | MITRE ATT&CK Navigator

[Return to the simplified correlation walkthrough](../README.md)
**Prepared for:** James Banday  |  **Snapshot:** December 27, 2026 HST  |  Enterprise ATT&CK v20

> Scope: Repository-mapped technique overlap, not a claim of production compromise or full group-profile attribution. Scores reflect documented hunt relevance, including reported behavior, hypotheses and gaps.

[Threat Hunt index](../../README.md) · [Repository home](../../../README.md) · [Detection Engineering](../../../detection-engineering/README.md)

## Download or open the Navigator layers

| Comparison | Navigator JSON |
|---|---|
| All ten individual pre-scored hunt layers | [All_10_Individual_Layers.json](../navigator-layers/All_10_Individual_Layers.json) |
| Four individual named actor / cluster layers (all scored 10) | [APT_4_Individual_Layers.json](../navigator-layers/APT_4_Individual_Layers.json) |
| Four named actor / cluster combined | [Combined_APT_Hunts.json](../navigator-layers/Combined_APT_Hunts.json) |
| All 10 proactive threat cases combined | [Combined_All_Threat_Hunts.json](../navigator-layers/Combined_All_Threat_Hunts.json) |
| Six campaign / malware cases | [Campaign_Malware_6_Individual_Layers.json](../navigator-layers/Campaign_Malware_6_Individual_Layers.json) |
| Four sources with their combined layer | [APT_4_plus_Combined.json](../navigator-layers/APT_4_plus_Combined.json) |
| Both batch totals and their combined result | [Combined_Two_Batches.json](../navigator-layers/Combined_Two_Batches.json) |
| Optional portfolio view including two training controls | [Combined_Portfolio_Including_Controls.json](../navigator-layers/Combined_Portfolio_Including_Controls.json) |

**How to load:** Open each JSON file in GitHub and select **Download raw file**, then upload it in Navigator using **Open Existing Layer → Upload from local**. Individual case JSON files are in [layers/](../layers/). The [correlation CSV](../data/correlation-matrix.csv) and [evidence manifest](../data/evidence-manifest.csv) provide case-level scoring and image provenance.

## 1. Open the four named actor layers
Run from Kali:

~~~bash
xdg-open https://mitre-attack.github.io/attack-navigator/
~~~
**Overview:** Opens the interactive ATT&CK matrix.

1. Select **Open Existing Layer → Upload from local**. Open `APT_4_Individual_Layers.json` to load the four scored tabs together. Each selected technique already has a score of 10.
2. Click **+ → Create Layer from Other Layers**.
3. Choose **Enterprise ATT&CK v20** (same version as the source tabs). Verify yellow variables a, b, c, d appear on the four tabs.
4. Enter `a+b+c+d` in **Score Expression**. Leave other inheritance fields blank; name it **Combined APT Hunts** and select Create.
5. Sort by score (descending) or expand annotated sub-techniques. Set gradient low = 10 and high = 40 if desired. Open `Combined_APT_Hunts.json` to get the same precomputed scores and source comments/links immediately.

**Screenshot:** `01_combined_apt_groups_matrix.png` is a static preview, not a screenshot captured from Navigator. Capture your own native matrix after importing.

![Combined named actor matrix](../screenshots/01_combined_apt_groups_matrix.png)

## 2. Correlation results — four named actor cases
| Technique | Score | Contributing hunts |
|---|---:|---|
| T1078.004 — Valid Accounts: Cloud Accounts | 30 | APT29 / Midnight Blizzard, O-UNC-103 / ARTEX, Storm-3429 / Ivanti ITSM |
| T1098.001 — Additional Cloud Credentials | 30 | APT29 / Midnight Blizzard, O-UNC-103 / ARTEX, Storm-3429 / Ivanti ITSM |
| T1114.002 — Remote Email Collection | 30 | APT29 / Midnight Blizzard, O-UNC-103 / ARTEX, Storm-3429 / Ivanti ITSM |

**No technique is mapped in all four named actor cases.** The highest score is 30. Patchwork's two documented lab mappings are different from the shared cloud identity/collection mappings. These are hunt-specific mappings, not every technique ever reported for each named group.

## 3. All ten proactive threat cases
Open `Combined_All_Threat_Hunts.json` directly to see the correlation across the four actor cases and six campaign/malware cases. The two control-only labs are not included. To reproduce manually:
- Create the named-actor combined layer as above and save it.
- Close the original four tabs after saving; open `Campaign_Malware_6_Individual_Layers.json`. Use the visible yellow variables to sum only these six layers (e.g. `a+b+c+d+e+f` if those are their letters). Save the result and close the six source tabs.
- Open only the named-actor combined and six-case combined layers. Create Layer from Other Layers with `a+b` (or their actual displayed variables). Navigator has a ten-active-layer limit, so do not try to open ten sources plus another combined tab.
- Or upload `Combined_Two_Batches.json` to open both subtotals and the combined result.

![Combined all threat matrix](../screenshots/02_combined_proactive_hunts_matrix.png)

| Technique | Score | Contributing hunts |
|---|---:|---|
| T1071.001 — Web Protocols | 40 | ClearFake ClickFix / ACR-Amatera, MacFinger / DownTheDRAIN, HashWhisker, njRAT |
| T1041 — Exfiltration Over C2 Channel | 30 | ClearFake ClickFix / ACR-Amatera, MacFinger / DownTheDRAIN, njRAT |
| T1078.004 — Valid Accounts: Cloud Accounts | 30 | APT29 / Midnight Blizzard, O-UNC-103 / ARTEX, Storm-3429 / Ivanti ITSM |
| T1098.001 — Additional Cloud Credentials | 30 | APT29 / Midnight Blizzard, O-UNC-103 / ARTEX, Storm-3429 / Ivanti ITSM |
| T1114.002 — Remote Email Collection | 30 | APT29 / Midnight Blizzard, O-UNC-103 / ARTEX, Storm-3429 / Ivanti ITSM |
| T1204.004 — Malicious Copy and Paste | 30 | ClearFake ClickFix / ACR-Amatera, MacFinger / DownTheDRAIN, RandApp / DotNetAgent |
| T1053.005 — Scheduled Task | 20 | Patchwork / QuasarRAT, RandApp / DotNetAgent |
| T1059.001 — PowerShell | 20 | ClearFake ClickFix / ACR-Amatera, njRAT |
| T1105 — Ingress Tool Transfer | 20 | ClearFake ClickFix / ACR-Amatera, MacFinger / DownTheDRAIN |

## 4. Hunt scope and evidence
| Hunt | Type | Outcome and limit |
|---|---|---|
| [APT29 / Midnight Blizzard](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/APT29/README.md) | Named actor | Public intelligence review complete; local exposure not assessed. 18 Poisoned Source IOCs reportedly entered; one AndroSnitch intelligence record verified; Windows DNS and manual handset controls passed. Historical mobile logs missing; CaptiveCrunch identity visibility pending. |
| [O-UNC-103 / ARTEX](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/o-unc-103/README.md) | Named cluster | Inconclusive; CAT 0. No unauthorized access confirmed; reviewed two IPv4 sources with expected context, unresolved IPv6/alert and missing cloud audit records. |
| [Storm-3429 / Ivanti ITSM](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/storm-3429/README.md) | Named cluster | Inconclusive; CAT 0. 26 published IP indicators compared against 17,023 Graph records, zero exact matches; no Ivanti-named integration or unauthorized application credential change confirmed. |
| [Patchwork / QuasarRAT](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/patchwork/README.md) | Named actor-associated sample | Authorized lab activity; cloud inconclusive; CAT 0 (simulated CAT 2 scenario). Sample launch and file activity captured; Defender reported persistence artifacts and removal; external C2 and attribution not confirmed. Eight Defender KQL searches; exact sample YARA match. |
| [ClearFake ClickFix / ACR-Amatera](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/clearfake-amatera/README.md) | Campaign / malware | Network activity corroborated; CAT 0. One client contacted five follow-on names in six established TLS sessions; seven Suricata alerts in positive replay, zero in control. No execution, payload identity or credential theft confirmed. |
| [MacFinger / DownTheDRAIN](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/macfinger-down-the-drain/README.md) | Campaign / malware | Offline PCAP network activity corroborated. Same client contacted lure, received shell script and Mach-O file, and upgraded HTTP to WebSocket. Repeated POSTs recorded; no execution, theft or remote control established. |
| [RandApp / DotNetAgent](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/randapp/README.md) | Campaign / malware (state link assessed, no named group) | Hunt guide; no local results documented. VirusTotal snapshots are reputation context. Windows and macOS searches are planned; publisher assesses Iranian state link with moderate confidence, not confirmed named APT. |
| [HashWhisker](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/hashwhisker/README.md) | Malware family / sample | Scoped hash negative; network not assessed. Zero exact matches across 1,844 Windows process starts with SHA-256; network logs unusable. Generic process candidate was GeoClue, not confirmed Ligolo. |
| [RKPRootkit](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/rkprootkit/README.md) | Malware family / sample | CAT 0; no driver load confirmed. No exact match in 21 retained SHA-256 driver-load events; none during scoped hour. Local Defender quarantine of Downloads copy verified. |
| [njRAT](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/njrat/README.md) | Malware family / sample | Scoped hunt complete; no incident confirmed. 11,540 process starts with SHA-256, zero exact matches. Three DNS records showed no exact hostname match. One later benign Event 3 verified local-to-Splunk delivery only. |
| [Defender Email Awareness](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/defender-email-awareness/README.md) | Control / training only | CAT 0; harmless email delivery validated. One delivered inbound plain-text control verified in Outlook/Defender and imported into Splunk; no malicious link, attachment, click or compromise. |
| [Synthetic SOC Escalation](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/soc-escalation/README.md) | Control / training only | Synthetic escalation for human review. Synthetic sign-in and mailbox rule for same account; session linkage, authorization and delivery unresolved. |

**Two ancillary training controls:** Defender Email and Synthetic SOC Escalation are supplied separately in `layers/`. The optional `Combined_Portfolio_Including_Controls.json` includes them, but does not imply they are APT groups.

## 5. Evidence screenshots
Twenty selected original public repo screenshots are included with source links and SHA-256 checksums. See the [evidence manifest](../data/evidence-manifest.csv) for provenance. For all figures, follow the individual hunt README links. Synthetic SOC has no screenshot claimed here.

### APT29 / Midnight Blizzard
**Outcome:** 18 Poisoned Source IOCs reportedly entered; one AndroSnitch intelligence record verified; Windows DNS and manual handset controls passed. Historical mobile logs missing; CaptiveCrunch identity visibility pending.

**Coverage gap:** Historic mobile telemetry and campaign-window identity export

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/APT29/reference/mitre-attack-mapping.md)

![Intelligence record for AndroSnitch; not a device detection.](../evidence/01_APT29_32_sentinel-androsnitch-indicator-query.png)
**Evidence:** Intelligence record for AndroSnitch; not a device detection. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/APT29/assets/defender/32_sentinel-androsnitch-indicator-query.png)

![Three-row hostname control passed; not historical mobile telemetry.](../evidence/02_APT29_24_galaxy-dns-exact-match-test.png)
**Evidence:** Three-row hostname control passed; not historical mobile telemetry. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/APT29/assets/defender/24_galaxy-dns-exact-match-test.png)

### O-UNC-103 / ARTEX
**Outcome:** No unauthorized access confirmed; reviewed two IPv4 sources with expected context, unresolved IPv6/alert and missing cloud audit records.

**Coverage gap:** Mailbox and Graph audit coverage; unresolved IPv6 activity

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/o-unc-103/mitre-attack/README.md)

![Grouped sign-ins; unauthorized access not confirmed.](../evidence/13_o-unc-103_06_sign_in_result_counts.png)
**Evidence:** Grouped sign-ins; unauthorized access not confirmed. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/o-unc-103/screenshots/06_sign_in_result_counts.png)

![Zero Office activity records; mailbox collection not assessed.](../evidence/14_o-unc-103_11_office_activity_coverage.png)
**Evidence:** Zero Office activity records; mailbox collection not assessed. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/o-unc-103/screenshots/11_office_activity_coverage.png)

### Storm-3429 / Ivanti ITSM
**Outcome:** 26 published IP indicators compared against 17,023 Graph records, zero exact matches; no Ivanti-named integration or unauthorized application credential change confirmed.

**Coverage gap:** Application sign-in IP, Azure activity and Key Vault coverage; token/authorization linkage

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/storm-3429/mitre-attack/README.md)

![No exact matches for 26 IP IOCs in the reviewed Graph records.](../evidence/15_storm-3429_16_graph_ioc_results.png)
**Evidence:** No exact matches for 26 IP IOCs in the reviewed Graph records. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/storm-3429/screenshots/16_graph_ioc_results.png)

![Application sign-in IP coverage gap.](../evidence/16_storm-3429_12_application_ip_coverage.png)
**Evidence:** Application sign-in IP coverage gap. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/storm-3429/screenshots/12_application_ip_coverage.png)

### Patchwork / QuasarRAT
**Outcome:** Sample launch and file activity captured; Defender reported persistence artifacts and removal; external C2 and attribution not confirmed. Eight Defender KQL searches; exact sample YARA match.

**Coverage gap:** Independent scheduled-task registration/execution validation; cloud telemetry scope

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/patchwork/mitre-attack/README.md)

![Authorized sample launch and related file activity.](../evidence/17_patchwork_27_noriben_quasarrat_execution_timeline.png)
**Evidence:** Authorized sample launch and related file activity. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/patchwork/screenshots/27_noriben_quasarrat_execution_timeline.png)

![Defender-reported threat removal; persistence execution unverified.](../evidence/18_patchwork_31_defender_backdoor_persistence_removed.png)
**Evidence:** Defender-reported threat removal; persistence execution unverified. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/patchwork/screenshots/31_defender_backdoor_persistence_removed.png)

### ClearFake ClickFix / ACR-Amatera
**Outcome:** One client contacted five follow-on names in six established TLS sessions; seven Suricata alerts in positive replay, zero in control. No execution, payload identity or credential theft confirmed.

**Coverage gap:** Endpoint process, file and verified C2/exfiltration content

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/clearfake-amatera/reports/mitre-attack.md)

![Six TLS sessions to five reported hostnames; no C2 content confirmation.](../evidence/03_clearfake-amatera_11_follow_on_tls_matches.png)
**Evidence:** Six TLS sessions to five reported hostnames; no C2 content confirmation. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/clearfake-amatera/screenshots/11_follow_on_tls_matches.png)

![Seven positive replay alerts; matches case-specific network indicators.](../evidence/04_clearfake-amatera_17_suricata_positive_alert_counts.png)
**Evidence:** Seven positive replay alerts; matches case-specific network indicators. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/clearfake-amatera/screenshots/17_suricata_positive_alert_counts.png)

### MacFinger / DownTheDRAIN
**Outcome:** Same client contacted lure, received shell script and Mach-O file, and upgraded HTTP to WebSocket. Repeated POSTs recorded; no execution, theft or remote control established.

**Coverage gap:** macOS endpoint process/file/credential telemetry; POST contents

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/macfinger-down-the-drain/README.md)

![Correlated file and WebSocket metadata; execution not shown.](../evidence/05_macfinger-down-the-drain_08_file_and_websocket_metadata.png)
**Evidence:** Correlated file and WebSocket metadata; execution not shown. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/macfinger-down-the-drain/screenshots/08_file_and_websocket_metadata.png)

![HTTP 101 confirms protocol upgrade, not external control.](../evidence/06_macfinger-down-the-drain_10_websocket_upgrade_response.png)
**Evidence:** HTTP 101 confirms protocol upgrade, not external control. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/macfinger-down-the-drain/screenshots/10_websocket_upgrade_response.png)

### RandApp / DotNetAgent
**Outcome:** VirusTotal snapshots are reputation context. Windows and macOS searches are planned; publisher assesses Iranian state link with moderate confidence, not confirmed named APT.

**Coverage gap:** Run scoped authorized queries and validate endpoint coverage

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/randapp/README.md)

![Published file reputation reference; not a local detection.](../evidence/07_randapp_06_virustotal_randapp_arm64.png)
**Evidence:** Published file reputation reference; not a local detection. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/randapp/screenshots/06_virustotal_randapp_arm64.png)

### HashWhisker
**Outcome:** Zero exact matches across 1,844 Windows process starts with SHA-256; network logs unusable. Generic process candidate was GeoClue, not confirmed Ligolo.

**Coverage gap:** Network connection and DNS coverage; exact file matching cannot exclude variants

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/hashwhisker/README.md)

![Exact hash search: zero matches in reviewed process starts.](../evidence/08_hashwhisker_43_splunk_exact_hash_search.png)
**Evidence:** Exact hash search: zero matches in reviewed process starts. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/hashwhisker/screenshots/43_splunk_exact_hash_search.png)

![Network-coverage gap; historical connections not assessed.](../evidence/09_hashwhisker_46_splunk_event3_coverage.png)
**Evidence:** Network-coverage gap; historical connections not assessed. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/hashwhisker/screenshots/46_splunk_event3_coverage.png)

### RKPRootkit
**Outcome:** No exact match in 21 retained SHA-256 driver-load events; none during scoped hour. Local Defender quarantine of Downloads copy verified.

**Coverage gap:** Driver-load and hash coverage in scoped hour; central forwarding

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/rkprootkit/mitre-attack.md)

![Defender reported detection and quarantine of the Downloads copy.](../evidence/10_rkprootkit_32_defender_detection_and_quarantine.png)
**Evidence:** Defender reported detection and quarantine of the Downloads copy. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/rkprootkit/screenshots/32_defender_detection_and_quarantine.png)

![Exact native Defender records absent from indexed results.](../evidence/11_rkprootkit_44_splunk_defender_records_not_found.png)
**Evidence:** Exact native Defender records absent from indexed results. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/rkprootkit/screenshots/44_splunk_defender_records_not_found.png)

### njRAT
**Outcome:** 11,540 process starts with SHA-256, zero exact matches. Three DNS records showed no exact hostname match. One later benign Event 3 verified local-to-Splunk delivery only.

**Coverage gap:** Historical network coverage, persistence and variants

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/malware/njrat-incident-response/mitre-attack.md)

![No exact sample match in 11,540 SHA-256-bearing process records.](../evidence/19_njrat_10_splunk_sha256_hunt_redacted.png)
**Evidence:** No exact sample match in 11,540 SHA-256-bearing process records. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/malware/njrat-incident-response/assets/10_splunk_sha256_hunt_redacted.png)

![One benign Event 3 delivery validated; not historical network coverage.](../evidence/20_njrat_14_splunk_event3_delivery_verified_redacted.png)
**Evidence:** One benign Event 3 delivery validated; not historical network coverage. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/malware/njrat-incident-response/assets/14_splunk_event3_delivery_verified_redacted.png)

### Defender Email Awareness
**Outcome:** One delivered inbound plain-text control verified in Outlook/Defender and imported into Splunk; no malicious link, attachment, click or compromise.

**Coverage gap:** Advanced Hunting and live feed not verified; no click telemetry

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/defender-email-awareness/mitre-attack.md)

![One benign inbound delivered record; no phishing execution.](../evidence/12_defender-email-awareness_02_splunk_delivery_table.png)
**Evidence:** One benign inbound delivered record; no phishing execution. [Original screenshot](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/defender-email-awareness/screenshots/02_splunk_delivery_table.png)

### Synthetic SOC Escalation
**Outcome:** Synthetic sign-in and mailbox rule for same account; session linkage, authorization and delivery unresolved.

**Coverage gap:** No live evidence; validate session, rule approval, message delivery in real case

[Technique source](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/soc-escalation/README.md)

## 6. Evidence status codes

The correlation CSV uses the following codes. Scores do not depend on the status; they represent technique relevance only.

- **R**: Reported context / capability, not confirmed locally
- **H**: Hunt hypothesis or planned check
- **P**: Partial corroboration, full technique not established
- **L**: Observed authorized lab behavior, not a production intrusion
- **N**: Not observed in scoped records or benign exercise
- **U**: Not assessed or insufficient evidence

Analyst-derived mappings for MacFinger and RandApp are explicitly marked in layer comments. Enterprise mappings do not assess mobile exploit details. Exact parent/sub-technique IDs are counted independently, and scores are not rolled up to parents.

## References
- [Repository threat hunt index](https://github.com/jbanday808/apt-threat-hunting-public/blob/main/threat-hunt/README.md)
- [MITRE ATT&CK Navigator usage](https://github.com/mitre-attack/attack-navigator/blob/main/USAGE.md)
- [Navigator JSON layer specification v4.5](https://github.com/mitre-attack/attack-navigator/blob/main/layers/spec/v4.5/layerformat.md)
- [ATT&CK v20 updates](https://attack.mitre.org/resources/updates/updates-october-2026/)
