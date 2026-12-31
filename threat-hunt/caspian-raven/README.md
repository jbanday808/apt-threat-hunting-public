# Caspian Raven | Microsoft Office and Exchange proactive threat hunt

[Threat Hunt index](../README.md) | [Repository home](../../README.md)

**Author:** James Banday  
**Prepared:** December 30, 2026 (HST)  
**Status:** Planned; searches and local evidence collection not yet performed  
**Scope:** Authorized cybersecurity training or approved enterprise SOC telemetry only

## Executive Summary

**What is Caspian Raven?** Caspian Raven is a suspected state-aligned cyberespionage actor documented by Check Point Research on December 9, 2026. Reporting describes targeted activity against government, defense, energy and aviation organizations in the wider Caspian region. Check Point assessed that collection of Microsoft Exchange email was a primary objective. The reported activity involved deceptive documents, attempts to access accounts, and misuse of legitimate software.

**Why it matters:** Word, Outlook, Exchange and Microsoft 365 are common enterprise technologies. A security team can proactively review authorized records for related suspicious activity, even without receiving an alert.

**Important distinction:** The source report was published December 9, not during December 28–30. Reported targeting does not establish compromise of the U.S. DoD or any particular organization. This guide is a proposed defensive hunt, not an incident report or a record of completed work.

**Recorded result:** Pending. No local findings, affected accounts, or confirmed attribution have been established.

## 1. Understand the threat and establish the intelligence baseline

| Public reporting | Defensive relevance |
|---|---|
| Check Point Research, December 9, 2026 | Describes suspicious Word activity and an assessment of espionage focused on email collection. |
| Bangladesh government CERT advisory, December 17, 2026 | Warns government and defense organizations about reported Caspian Raven activity involving Office documents, account abuse and Exchange. |

Read the original public reporting before starting. Record publication date, observed activity dates, attribution confidence, affected products and high-level behaviors. Treat Caspian Raven as suspected state-aligned activity, not definitive APT28 attribution.

**Sources:** [Check Point Research: Caspian Raven](https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/) · [BGD e-GOV CIRT advisory](https://www.cirt.gov.bd/media?id=.pdf%2Fadv-2026-12-17_125726-0.pdf#page=2)

## 2. Define the proactive hunt hypothesis

**Hypothesis:** Unauthorized activity associated with suspicious Office-document delivery, unusual Office behavior or account misuse may be present in approved endpoint, email, identity or Exchange records.

```mermaid
flowchart LR
    A[Public intelligence] --> B[Approved security records]
    B --> C[Validate telemetry coverage]
    C --> D[Review email, endpoint and identity evidence]
    D --> E[Correlate findings]
    E --> F[TRUE, FALSE or INCONCLUSIVE]
```

**What is a hypothesis?** A testable question. Example: Do security records support a suspected unauthorized mailbox access event?

| Outcome | Decision criteria |
|---|---|
| TRUE | Corroborating evidence establishes unauthorized or malicious activity. |
| FALSE | Adequate verified telemetry does not support the hypothesis within the reviewed scope and time interval. |
| INCONCLUSIVE | Missing coverage or insufficient evidence prevents a reliable conclusion. |

Do not equate an individual warning sign with confirmed compromise or attribution.

## 3. Prepare the scope, time range and tools

- Obtain approved scope and read-only access to relevant records.
- Primary hunt: December 28–30, 2026 (HST), corresponding to `2026-12-28 10:00 UTC` inclusive through `2026-12-31 10:00 UTC` exclusive. Run the full interval after the end time; interim results must be marked partial.
- Optional expanded hunt: December 1–30, 2026 (HST), corresponding to `2026-12-01 10:00 UTC` inclusive through `2026-12-31 10:00 UTC` exclusive. Record expanded results separately rather than combining counts. [Microsoft Defender hunting uses UTC](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview).
- Inventory authorized Windows endpoints, Office versions, cloud services and any on-premises Exchange environment. Do not assume Exchange Online and Exchange Server share the same exposure or telemetry.
- Identify approved change records for software installations, file access, identity activity and mailbox administration.

| Tool | Defensive purpose |
|---|---|
| Microsoft Defender XDR / Advanced Hunting | Review existing endpoint and email events. |
| Microsoft Sentinel / Azure Log Analytics | Search available identity and Office audit records. |
| Microsoft Entra ID | Review anomalous sign-in and account access records. |
| Trellix HX/ePO | Review existing endpoint alerts and incidents, if deployed. |
| Splunk | Review authorized Windows, email, firewall and proxy records, if available. |
| Existing ACAS/Nessus results | Check recorded software inventory and vulnerability findings. |
| MITRE ATT&CK | Classify supported behaviors. |
| Approved case-management system | Record evidence, findings, limitations and decisions. |

For government cloud environments, confirm the correct portal using [Microsoft's government guidance](https://learn.microsoft.com/en-us/defender-office-365/mdo-gov). Feature availability depends on licensing, cloud environment and data connectors. Do not use personal accounts, public file-sharing services or unapproved tools for operational evidence.

## 4. Verify log coverage before searching

**What is log coverage?** The systems, activities and time periods recorded by security tools. Missing data can prevent a reliable conclusion.

**Query 01 – Endpoint coverage (Defender Advanced Hunting):**

```kusto
DeviceProcessEvents
| where Timestamp >= datetime(2026-12-28T10:00:00Z)
    and Timestamp < datetime(2026-12-31T10:00:00Z)
| summarize Records=count(), Devices=dcount(DeviceId),
    FirstSeen=min(Timestamp), LastSeen=max(Timestamp)
```

**Explanation:** Counts available process records and devices, showing the first and last timestamps.

Check email attachment, identity and mailbox audit table availability separately. Record each dataset's requested UTC interval, available first and last timestamps, record count, and partial or missing coverage. For any inaccessible table, document the missing data source, access limitation and impact. An aggregate count does not prove full-period coverage.

## 5. Review suspicious Office document delivery

**What to look for:** Unexpected Office attachments, mismatched business context, quarantined messages, untrusted senders or unusual documents flagged by approved email security tools.

**Query 02 – Attachment inventory (Defender):**

```kusto
EmailAttachmentInfo
| where Timestamp >= datetime(2026-12-28T10:00:00Z)
    and Timestamp < datetime(2026-12-31T10:00:00Z)
| where FileName endswith '.docm'
    or FileName endswith '.xlsm'
    or FileName endswith '.pptm'
    or FileName endswith '.lnk'
| summarize AttachmentCount=count() by FileName, ThreatTypes
| order by AttachmentCount desc
```

**Explanation:** Summarizes recorded attachment types for analyst review. Macro-enabled documents and shortcuts also have legitimate uses.

**Record:** Attachment count, relevant existing alert identifiers, delivery disposition, and a sanitized description. Use the authorized portal for evidence review; never open a suspicious attachment.

## 6. Review unusual Office application activity

Public reporting described an unexpected process relationship involving Word. Hunt for recorded Office activity that differs from the approved application baseline.

**Query 03 – Office-created process summary (Defender):**

```kusto
DeviceProcessEvents
| where Timestamp >= datetime(2026-12-28T10:00:00Z)
    and Timestamp < datetime(2026-12-31T10:00:00Z)
| where InitiatingProcessFileName in~
    ('winword.exe','excel.exe','powerpnt.exe','outlook.exe')
| summarize EventCount=count(), Devices=dcount(DeviceId)
    by InitiatingProcessFileName, FileName
| order by EventCount asc
```

**Explanation:** Counts recorded programs started by Office applications. Rare or unexpected activity warrants verification against known legitimate software behavior.

**What to look for:** Corroborating endpoint alerts, unexpected file activity, unapproved application launches or a deviation from approved software behavior. Review historical records rather than executing samples or reproducing attacker behavior.

## 7. Review identity and mailbox records

### Review sign-in activity

**Query 04 – Sign-in summary (Sentinel / Log Analytics):**

```kusto
SigninLogs
| where TimeGenerated >= datetime(2026-12-28T10:00:00Z)
    and TimeGenerated < datetime(2026-12-31T10:00:00Z)
| summarize Successful=countif(ResultType == '0'),
    Failed=countif(ResultType != '0')
    by bin(TimeGenerated, 1d), AppDisplayName
| order by TimeGenerated desc
```

**Explanation:** Summarizes successful and failed sign-in counts. An unexpected change may warrant review of the associated approved account records.

### Review Office audit coverage and mailbox activity

**Query 05 – Office audit operation inventory (Sentinel):**

```kusto
OfficeActivity
| where TimeGenerated >= datetime(2026-12-28T10:00:00Z)
    and TimeGenerated < datetime(2026-12-31T10:00:00Z)
| summarize Events=count() by Operation
| order by Events desc
```

**Explanation:** Identifies recorded Office audit operations and counts. Review relevant mailbox access, inbox rule changes, permission changes and unusually high data access using the approved audit interface. Compare with legitimate administrative activity.

If an on-premises Exchange Server is in scope, coordinate approved review of existing Exchange audit and endpoint logs with the Exchange administrators. Entra cloud sign-in records are not a substitute for on-premises Exchange records.

**Schema references:** [Defender hunting schema](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables) · [EmailAttachmentInfo](https://learn.microsoft.com/defender-xdr/advanced-hunting-emailattachmentinfo-table) · [DeviceProcessEvents](https://learn.microsoft.com/defender-xdr/advanced-hunting-deviceprocessevents-table) · [SigninLogs](https://learn.microsoft.com/azure/azure-monitor/reference/tables/signinlogs) · [OfficeActivity](https://learn.microsoft.com/azure/azure-monitor/reference/tables/officeactivity)

Queries are proposed read-only examples and have not been validated in a tenant. Use the fixed primary interval throughout the dated hunt; change only the start to the documented expanded interval when performing a separate expanded run. Adjust fields to the approved schema and available retention. Never export restricted data to a public repository.

## 8. Correlate findings and determine the outcome

Build a timeline of supporting records using approved identifiers and normalized UTC timestamps. Verify every suspected malicious event against approved administrative activity, endpoint verdicts, and the surrounding context.

| Investigation question | Result |
|---|---|
| Was a suspicious attachment recorded? | Pending |
| Did an Office application perform unusual activity? | Pending |
| Was unauthorized account access corroborated? | Pending |
| Was unauthorized mailbox access corroborated? | Pending |
| Was relevant log coverage adequate? | Pending |
| Overall hypothesis | Not assessed |

### Measurable results

| Metric | Result |
|---|---|
| Public intelligence sources selected | 2 |
| Proposed read-only KQL searches | 5 |
| Local searches executed | Not yet performed |
| Records reviewed | Not measured |
| Corroborated incidents | Not assessed |
| Local attribution | Not established |

Record a separate result for each query, duration, data source, scope and count. A zero-match result does not establish absence of malicious activity unless adequate coverage was verified.

## 9. Incident response workflow (if TRUE)

1. **Preparation:** Confirm applicable approved SOP and establish an incident record.
2. **Identification:** Validate evidence, scope affected systems and accounts.
3. **Containment:** Coordinate authorized protection of affected endpoints and accounts through the SOC.
4. **Eradication:** Authorized teams remove verified malicious artifacts and resolve confirmed weaknesses.
5. **Recovery:** Verify security controls, account health and normal operations before returning services to use.
6. **Lessons learned:** Document the root cause where established, detection gaps and corrective actions.
7. **Reporting:** Escalate through the approved chain of command and assign incident category under the applicable policy. Training alone is not a confirmed production incident.

## 10. MITRE ATT&CK mapping

| Technique | Relevant reported behavior / defensive focus | Local verification |
|---|---|---|
| [T1566.001 – Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/) | Suspicious document delivery | Pending |
| [T1204.002 – Malicious File](https://attack.mitre.org/techniques/T1204/002/) | Evidence of unsafe file execution | Pending |
| [T1110.003 – Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | Abnormal authentication failures | Pending |
| [T1078 – Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Unauthorized account usage | Pending |
| [T1114 – Email Collection](https://attack.mitre.org/techniques/T1114/) | Unauthorized mailbox access | Pending |

Reported behaviors are hypotheses for defensive review. None of the techniques are claimed as confirmed local activity.

## Planned screenshot and evidence index

| Figure | Filename | Description |
|---:|---|---|
| 01 | 01_public_intelligence.png | Public campaign overview and date |
| 02 | 02_hunt_scope.png | Sanitized authorized hunt scope |
| 03 | 03_telemetry_coverage.png | Data availability and time range |
| 04 | 04_email_attachment_review.png | Attachment summary |
| 05 | 05_office_process_activity.png | Office activity review |
| 06 | 06_identity_review.png | Sign-in summary |
| 07 | 07_office_audit_review.png | Audit operation review |
| 08 | 08_evidence_correlation.png | Sanitized timeline |
| 09 | 09_hypothesis_outcome.png | Final decision and limitations |
| 10 | 10_mitre_attack_mapping.png | Supported technique mapping |

**Evidence handling:** Screenshots listed above are planned, not captured or uploaded. Publish only approved synthetic or fully sanitized examples, without operational DoD identifiers, account information, sensitive logs or credentials.

## Next action

Begin **Step 3: scope and tools**, then run the Step 4 coverage checks in the approved training environment. Record actual results before publishing an incident report or claiming the hunt is complete.
