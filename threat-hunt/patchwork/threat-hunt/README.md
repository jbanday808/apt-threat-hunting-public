# Proactive threat hunt: Patchwork / QuasarRAT

[Back to walkthrough](../README.md) · [KQL queries](../../../detection-engineering/patchwork/kql/README.md) · [Incident report](../../../incident-response/patchwork/incident-report.md)

**What is proactive threat hunting?** Proactively searching security records for signs of a threat, even when no alert has appeared. For example, an analyst can compare a known malicious file's digital fingerprint with recorded file activity.

**Objective:** Determine whether the available Microsoft Defender records contain indicators associated with the verified QuasarRAT sample. Historical Patchwork reporting informs this hunt; the sample's attribution to Patchwork is unverified.

## Step-by-step threat hunt

| Step | What the analyst did | Detailed walkthrough |
|---|---|---|
| 1. Research the threat | Reviewed published reporting and sample reputation. | [Threat intelligence](../../../static-analysis/patchwork/README.md#step-1--understand-the-threat) |
| 2. Prepare indicators | Used the verified file fingerprint and related filenames. | [Intel explorer setup](../../../detection-engineering/patchwork/kql/README.md#intel-explorer-indicator) |
| 3. Check logging coverage | Counted available records and checked their latest timestamps. | [Coverage query](../../../detection-engineering/patchwork/kql/README.md#1-verify-logging-coverage) |
| 4. Search for file indicators | Searched exact SHA-256 and SHA-1 fingerprints. | [SHA-256](../../../detection-engineering/patchwork/kql/README.md#2-exact-sha-256-file-search) · [SHA-1](../../../detection-engineering/patchwork/kql/README.md#8-alternative-sha-1-file-search) |
| 5. Search related activity | Reviewed process, file, scheduled-task, registry and alert records. | [KQL searches and evidence](../../../detection-engineering/patchwork/kql/README.md#executed-queries) |
| 6. Correlate findings | Compared cloud results with local Noriben and Defender evidence. | [Windows monitoring](../../../dynamic-analysis/patchwork/README.md) |
| 7. Document and respond | Recorded the outcome, limitations and recommended response. | [Incident report](../../../incident-response/patchwork/incident-report.md) |

## Results

| Check | Finding |
|---|---|
| Logging coverage | 25,841 historical VM events across five log types; latest records preceded the lab. |
| Targeted searches | Seven searches returned zero matches. |
| Local evidence | Noriben recorded a process launch; Defender reported backdoor-related artifacts and removal. |
| Cloud hunt outcome | **INCONCLUSIVE**: the relevant lab period was not covered by the available VM telemetry. |

**Why it matters:** No search results do not automatically mean no threat exists. Check whether the security records cover the relevant time before drawing a conclusion.

**Evidence:** [Figures 35–45 and line-by-line KQL explanations](../../../detection-engineering/patchwork/kql/README.md). All original evidence figures remain in the [screenshot index](../screenshots/README.md).

**Next:** [MITRE ATT&CK mapping](../mitre-attack/README.md) · [Incident response](../../../incident-response/patchwork/incident-response.md).
