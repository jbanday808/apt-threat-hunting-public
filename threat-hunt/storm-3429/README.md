# Storm-3429 | Ivanti ITSM proactive threat hunt

**Author:** James Banday · **Date:** December 24, 2026 HST · **Status:** Completed scoped training hunt; inconclusive overall.

## Executive Summary

**What I investigated:** Whether publicly reported signs of Storm-3429 appeared in an authorized Microsoft cloud training environment.

**Why it matters:** Stolen application credentials can put cloud services at risk. Threat hunting helps security teams identify evidence of suspicious activity and determine whether further investigation is needed.

**Result:** **INCONCLUSIVE.** No exact matches were found for the published IP indicators and no unauthorized application access was confirmed. Some records lacked important details, so the investigation could not rule out the full hypothesis.

## Measurable Results

| Metric | Result |
|---|---:|
| Microsoft Graph records reviewed in the exact indicator search | 17,023 |
| Application sign-in records reviewed | 150 |
| Microsoft Entra audit records reviewed at the coverage check | 72 |
| Published network indicators checked | 26 |
| Exact matches in the Graph indicator search | 0 |
| [Reported attacker behaviors mapped to MITRE ATT&CK](mitre-attack/README.md) | 10 |
| [Incident response workflow](../../incident-response/storm-3429/incident-response.md) | 7 steps |

**What I learned:** Zero matches do not necessarily mean an environment is safe. First confirm that the records contain the details needed to make a reliable decision. This was a training investigation, not a confirmed production incident.

**Start here:** [How the hunt works](#overview-of-proactive-threat-hunting) · [Final determination](#10-determine-the-hypothesis-outcome) · [Incident report](../../incident-response/storm-3429/incident-report.md) · [Screenshots](screenshots/README.md)

## Overview of Proactive Threat Hunting

**What is proactive threat hunting?** Proactive threat hunting means actively searching security records for possible threats instead of waiting for an alert. For example, an analyst can review unusual sign-ins to determine whether an account may have been accessed without permission. Findings must be supported by evidence.

**What is a threat hunt hypothesis?** A hypothesis is a specific question that can be tested against evidence. For example, an analyst may ask whether a known suspicious sign-in appeared in an approved account's records. Record whether the evidence supports the question, does not support it, or is inconclusive.

**What is Ivanti ITSM?** Ivanti IT Service Management is software that helps organizations manage IT support work and service requests. For example, an organization may connect it to Microsoft cloud services to support its workflow. This hunt considered reported exposure of integration credentials; no unauthorized application access was confirmed.

**What is Microsoft Entra ID?** Microsoft Entra ID manages access to Microsoft cloud applications and records sign-in activity. For example, an analyst can review whether a user sign-in succeeded or required additional verification. A sign-in record alone does not establish who was behind it.

**What is KQL?** KQL (Kusto Query Language) is used to search and summarize data in Microsoft security tools. For example, an analyst can filter sign-in records to a particular time period and count them. A query only finds information present in the records being searched.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Tools and software used

| Tool | What it does | How it supported this hunt |
|---|---|---|
| Ivanti ITSM security advisory | Explains the vendor-reported security incident. | Used the advisory for indicators and context; no live Ivanti system was accessed. |
| Microsoft Defender XDR / Advanced Hunting | Searches available security records. | Reviewed application sign-ins and Microsoft Graph activity. |
| Microsoft Sentinel | Centralizes security records for analysis. | Checked whether application and cloud logs were available. |
| Azure Log Analytics | Stores and searches logs in a workspace. | Checked workspace coverage and relevant Azure audit tables. |
| Microsoft Entra ID | Manages cloud users, applications and access. | Reviewed sign-ins, application identities and directory changes. |
| Microsoft Graph audit logs | Record application requests to Microsoft cloud services. | Reviewed directory and mailbox-related activity and compared published indicators. |
| Azure Portal | Provides a visual view of Azure resources and monitoring. | Checked selected subscription resources and activity. |
| Azure Resource Manager / Azure Activity Log | Manage and record Azure resource activity. | Checked for recorded resource management and permission changes. |
| Azure Key Vault | Stores sensitive application secrets, keys and certificates. | Checked available inventory and audit coverage; historical activity remained unassessed. |
| KQL | Searches, filters and counts security records. | Ran scoped queries and recorded matches, counts and missing visibility. |
| MITRE ATT&CK | Describes known attacker behaviors. | Mapped reported behaviors; none confirmed locally. |
| TheHive-style report | Structures findings and actions. | Documented evidence and limitations; no live TheHive deployment. |

## 1. Understanding the Threat

Storm-3429 is the cluster Microsoft reported abusing credentials shared with Ivanti IT Service Management (ITSM) integrations. The actor used application identities rather than ordinary user sign-ins; an application credential is a secret allowing software to authenticate without a person entering a password. The available reports concern credential exposure, not a confirmed zero-day. The hunt tests whether published IP indicators or suspicious application activity appear in an authorized Microsoft environment.

[Microsoft campaign report](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/) · [Ivanti advisory](https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US) · [Attack chain and timeline](diagrams/README.md)

![Attack chain](diagrams/attack-chain.png)

## 2. Proactive Threat Hunt Hypothesis and Decision Criteria

**Hypothesis:** A compromised application credential may have enabled unauthorized access, directory discovery, credential changes, Azure resource access or email collection.

![Proactive Threat Hunt Hypothesis: TRUE, FALSE and INCONCLUSIVE](diagrams/hypothesis.png)

*Proactive Threat Hunt Hypothesis and decision criteria.*

Before running queries, understand the three possible outcomes:

- **TRUE:** Corroborated evidence confirms unauthorized access. Escalate and follow the approved incident response process.
- **FALSE:** Adequate log coverage and validated evidence do not support the hypothesis within the reviewed scope. Document and continue monitoring.
- **INCONCLUSIVE:** Evidence or log coverage is insufficient to determine the outcome. Investigate the gaps and reassess.

### Prepare the tools and scope

1. Sign in to an authorized account at [Microsoft Defender](https://security.microsoft.com).
2. Open **Investigation & response → Hunting → Advanced hunting**; select the appropriate Sentinel workspace if connected.
3. Set the time range to cover December 17, 2026 UTC through the investigation end. The completed hunt ran December 24, 12:29–13:26 HST. KQL dates are UTC; the portal displayed HST. To repeat a fixed-window search, add `| where Timestamp < datetime(2026-12-24 23:27:00)` after the start filter (use `TimeGenerated` for workspace tables). Historical counts can differ because ingestion and retention change.
4. Copy one query at a time from the [query library](../../detection-engineering/storm-3429/queries/README.md), select the entire query and press **Run query**.
5. Save the result, count and time window. Do not change production resources; use approved read-only access.

![Figure 01: Microsoft Defender Advanced Hunting setup](screenshots/01_defender_setup.png)

*Figure 01: Microsoft Defender Advanced Hunting setup.*

## 3. Verify logging coverage

**Run:** [Q01](../../detection-engineering/storm-3429/queries/Q01.kql) · [Q01A](../../detection-engineering/storm-3429/queries/Q01A.kql) · [Q02](../../detection-engineering/storm-3429/queries/Q02.kql) · [Q03](../../detection-engineering/storm-3429/queries/Q03.kql) · [Q03A](../../detection-engineering/storm-3429/queries/Q03A.kql)

**What to look for:** Records, earliest timestamp and latest timestamp. The workspace application and Graph tables returned zero, but Defender-native tables returned records. Audit logs returned 72 records.

| Source | Initial count |
|---|---:|
| Sentinel application sign-ins | 0 |
| Defender application/managed identity sign-ins | 150 |
| Entra AuditLogs | 72 |
| Sentinel Graph activity | 0 |
| Defender Graph API audit | 16,459 |

Counts increased as fresh events arrived. Zero rows do not prove the absence of malicious activity.

![Figure 02: Sentinel application sign-in coverage](screenshots/02_sentinel_application_signin_coverage.png)

*Figure 02: Sentinel application sign-in coverage.*

![Figure 03: Defender application sign-in coverage](screenshots/03_defender_application_signin_coverage.png)

*Figure 03: Defender application sign-in coverage.*

![Figure 04: Microsoft Entra audit log coverage](screenshots/04_entra_audit_coverage.png)

*Figure 04: Microsoft Entra audit log coverage.*

![Figure 05: Sentinel Microsoft Graph activity coverage](screenshots/05_sentinel_graph_coverage.png)

*Figure 05: Sentinel Microsoft Graph activity coverage.*

![Figure 06: Defender Microsoft Graph API audit coverage](screenshots/06_defender_graph_coverage.png)

*Figure 06: Defender Microsoft Graph API audit coverage.*

## 4. Identify Ivanti integrations

**Run:** [Q04](../../detection-engineering/storm-3429/queries/Q04.kql)

In [Entra admin center](https://entra.microsoft.com), open **Enterprise applications → All applications**, search Ivanti; then **App registrations → All applications**, search Ivanti.

**Finding:** No Ivanti-named sign-ins, enterprise applications or registrations were returned. Ask the application owner about renamed, historical or deleted integrations before excluding exposure.

![Figure 07: Ivanti application sign-in name search](screenshots/07_ivanti_signin_name_search.png)

*Figure 07: Ivanti application sign-in name search.*

![Figure 08: Enterprise applications: Ivanti search](screenshots/08_enterprise_apps_ivanti_search.png)

*Figure 08: Enterprise applications: Ivanti search.*

![Figure 09: App registrations: Ivanti search](screenshots/09_app_registrations_ivanti_search.png)

*Figure 09: App registrations: Ivanti search.*

## 5. Check published indicators and application sign-ins

**Run:** [Q05](../../detection-engineering/storm-3429/queries/Q05.kql) · [Q06](../../detection-engineering/storm-3429/queries/Q06.kql) · [Q06A](../../detection-engineering/storm-3429/queries/Q06A.kql) · [Q06B](../../detection-engineering/storm-3429/queries/Q06B.kql) · [Q05A](../../detection-engineering/storm-3429/queries/Q05A.kql). Optional [Q07](../../detection-engineering/storm-3429/queries/Q07.kql) only when application sign-in IPs are available.

**What to look for:** The 26 unique IP indicators from the vendor reports, unfamiliar applications, authentication failures and successful sign-ins. Do not interpret an empty IP field as a clean result.

**Finding:** 150 application sign-ins; 148 error 1000901 and 2 success records, associated with two recognized applications. No IP addresses populated. The Graph check returned 16,904 populated IPs at the coverage check; a later exact IOC search found **0 matches in 17,023 records**. Recognition of an application is not proof each request was authorized.

![Figure 10: Application sign-in IOC query](screenshots/10_application_ioc_query.png)

*Figure 10: Application sign-in IOC query.*

![Figure 11: Application sign-in outcomes](screenshots/11_application_signin_outcomes.png)

*Figure 11: Application sign-in outcomes.*

![Figure 12: Application sign-in IP address coverage](screenshots/12_application_ip_coverage.png)

*Figure 12: Application sign-in IP address coverage.*

![Figure 13: Microsoft Graph IP address coverage](screenshots/13_graph_ip_coverage.png)

*Figure 13: Microsoft Graph IP address coverage.*

![Figure 16: Microsoft Graph IOC comparison results](screenshots/16_graph_ioc_results.png)

*Figure 16: Microsoft Graph IOC comparison results.*

The initial IOC variable error was corrected; see [troubleshooting: IOC variable error](../../troubleshooting/threat-hunt/storm-3429/README.md#ioc-variable-not-recognized) for Figures 14–15.

## 6. Review application and credential changes

**Run:** [Q08](../../detection-engineering/storm-3429/queries/Q08.kql) · [Q08A](../../detection-engineering/storm-3429/queries/Q08A.kql) · [Q08B](../../detection-engineering/storm-3429/queries/Q08B.kql) · [Q08C](../../detection-engineering/storm-3429/queries/Q08C.kql) · [Q08D](../../detection-engineering/storm-3429/queries/Q08D.kql)

**What to look for:** New application secrets or certificates, new service principals, permission changes, the initiating actor and the modified property. Check whether the change was approved.

**Finding:** The keyword search returned no rows. Broadening the audit search found 12 application-related operations; a later property view showed 10 property entries on application/service-principal operations. Work IQ creation was consistent with Microsoft JIT provisioning; Microsoft first-party app context was reviewed. No unauthorized credential addition was confirmed. The broader review does not prove every operation was legitimate.

![Figure 17: Audit keyword search](screenshots/17_audit_keyword_search.png)

*Figure 17: Audit keyword search.*

![Figure 18: Audit initiating actor and target details](screenshots/18_audit_actor_target_detail.png)

*Figure 18: Audit initiating actor and target details.*

![Figure 19: Application-related audit operations](screenshots/19_audit_application_operations.png)

*Figure 19: Application-related audit operations.*

![Figure 20: Modified application properties](screenshots/20_audit_modified_properties.png)

*Figure 20: Modified application properties.*

![Figure 21: Microsoft Work IQ application verification](screenshots/21_work_iq_verification.png)

*Figure 21: Microsoft Work IQ application verification.*

## 7. Review directory discovery and application activity

**Run:** [Q09](../../detection-engineering/storm-3429/queries/Q09.kql) · [Q09A](../../detection-engineering/storm-3429/queries/Q09A.kql) · [Q09B](../../detection-engineering/storm-3429/queries/Q09B.kql) · [Q09C](../../detection-engineering/storm-3429/queries/Q09C.kql)

**What to look for:** Unexpected applications requesting users, groups or roles. Confirm unfamiliar IDs with the owner and official first-party documentation; do not assume a missing delegated scope means malicious app-only access.

**Finding:** 80 grouped directory request rows; 53 groups with blank scope. One selected application ID was identified in [Microsoft's official Defender documentation](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption#disable-user-considerations) as Microsoft Defender for Identity-related. It made 2,661 GET requests to Microsoft.DirectoryServices (2,656 HTTP 200; five HTTP 404). No corresponding sign-in was returned; the other groups and request authorization were not fully verified.

![Figure 22: Microsoft Graph directory requests](screenshots/22_graph_directory_requests.png)

*Figure 22: Microsoft Graph directory requests.*

![Figure 23: Directory requests with missing scope values](screenshots/23_graph_scope_filtered_requests.png)

*Figure 23: Directory requests with missing scope values.*

![Figure 24: Defender for Identity enterprise application lookup](screenshots/24_defender_identity_enterprise_lookup.png)

*Figure 24: Defender for Identity enterprise application lookup.*

![Figure 25: Defender for Identity app registration lookup](screenshots/25_defender_identity_registration_lookup.png)

*Figure 25: Defender for Identity app registration lookup.*

![Figure 26: Selected Microsoft application sign-in lookup](screenshots/26_defender_identity_signin_lookup.png)

*Figure 26: Selected Microsoft application sign-in lookup.*

![Figure 27: Selected Microsoft application Graph requests](screenshots/27_defender_identity_graph_requests.png)

*Figure 27: Selected Microsoft application Graph requests.*

## 8. Review mailbox requests and correlate tokens

**Run:** [Q10](../../detection-engineering/storm-3429/queries/Q10.kql) · [Q10A](../../detection-engineering/storm-3429/queries/Q10A.kql) · [Q11](../../detection-engineering/storm-3429/queries/Q11.kql) · [Q11A](../../detection-engineering/storm-3429/queries/Q11A.kql)

**What to look for:** Unexpected mailbox requests, access without known business purpose, and matching token identifiers between successful sign-ins and Graph requests. HTTP 200 means the request succeeded, not that it was approved.

**Finding:** Three application IDs produced 17 successful mailbox-related GETs (10, 4, 3); delegated scope was present in each group. Token identifiers were populated on 150 sign-ins and 17,621 Graph records at one check. A later scoped comparison found zero matching successful sign-in token IDs among 17,626 Graph records. No direct token link was established; mailbox authorization and the actual contents accessed were not verified.

![Figure 28: Microsoft Graph mailbox requests](screenshots/28_graph_mailbox_requests.png)

*Figure 28: Microsoft Graph mailbox requests.*

![Figure 29: Mailbox requests: delegated scope review](screenshots/29_graph_mailbox_delegated_scopes.png)

*Figure 29: Mailbox requests: delegated scope review.*

![Figure 30: Token identifier coverage](screenshots/30_token_coverage.png)

*Figure 30: Token identifier coverage.*

![Figure 31: Sign-in and Microsoft Graph token correlation](screenshots/31_token_correlation.png)

*Figure 31: Sign-in and Microsoft Graph token correlation.*

## 9. Check Azure Resource Manager and Key Vault

**Run:** [Q12](../../detection-engineering/storm-3429/queries/Q12.kql) · [Q14](../../detection-engineering/storm-3429/queries/Q14.kql) · [Q14A](../../detection-engineering/storm-3429/queries/Q14A.kql). If the corresponding logs are populated, use optional [Q13](../../detection-engineering/storm-3429/queries/Q13.kql) · [Q15](../../detection-engineering/storm-3429/queries/Q15.kql).

1. Open [Azure Portal](https://portal.azure.com) → **Monitor → Activity Log**. Select the authorized subscription and campaign dates.
2. Review unexpected resource changes, role assignments, storage key retrieval, AKS administrator credential requests and VM operations where available. Azure Activity Log does not generally capture read-only discovery; check resource-specific audit logs.
3. Open **Key vaults**, confirm the selected subscription and inventory, and check diagnostic settings and vault audit logs if a vault exists.
4. Record missing coverage rather than creating resources or changing settings during the hunt.

**Finding:** AzureActivity and both Key Vault audit queries returned zero; Activity Log portal showed two older rows outside the campaign window; no active vault was visible in the selected subscription. Historical inventory and resource-specific activity were not assessed.

![Figure 32: Azure Activity log coverage](screenshots/32_azure_activity_coverage.png)

*Figure 32: Azure Activity log coverage.*

![Figure 33: Azure Key Vault audit coverage](screenshots/33_key_vault_audit_coverage.png)

*Figure 33: Azure Key Vault audit coverage.*

![Figure 34: Legacy Key Vault diagnostic coverage](screenshots/34_legacy_key_vault_coverage.png)

*Figure 34: Legacy Key Vault diagnostic coverage.*

![Figure 35: Azure Key Vault inventory](screenshots/35_key_vault_inventory.png)

*Figure 35: Azure Key Vault inventory.*

## 10. Determine the hypothesis outcome

Compare the verified results from Steps 3–9 with the decision criteria in [Step 2](#2-proactive-threat-hunt-hypothesis-and-decision-criteria).

- **Published IP indicators:** Zero exact matches against 26 indicators in 17,023 Microsoft Graph records.
- **Application identities:** No Ivanti-named integration or unauthorized application credential addition was confirmed.
- **Evidence gaps:** All 150 application sign-in records lacked IP addresses; Azure and Key Vault audit coverage was limited.

**Final determination: INCONCLUSIVE.** No unauthorized access or Storm-3429 activity was confirmed in the reviewed records. Missing telemetry prevents ruling out the full hypothesis. Document the limitations, investigate coverage gaps and continue monitoring.

## 11. Apply the appropriate response

See [seven-step incident response](../../incident-response/storm-3429/incident-response.md), [MITRE ATT&CK mapping](mitre-attack/README.md) and [mitigations](../../incident-response/storm-3429/mitigations/README.md). No production response was performed. If an organization shared relevant credentials with commercial Ivanti ITSM, follow Ivanti's rotation guidance regardless of hunt results. Do not isolate or reimage a computer without endpoint evidence and authorization.

## 12. Document and hand off

- Record the date, scope, log counts, query results, evidence and limitations.
- Assign follow-up owners: Entra sign-in IP coverage, remaining Graph requests, Azure resource logs, integration exposure.
- Report what was confirmed, what was not assessed and the recommended next action.
- Classification: [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) is a training label, not a confirmed production incident.

[Incident report](../../incident-response/storm-3429/incident-report.md) · [All KQL queries](../../detection-engineering/storm-3429/queries/README.md) · [All 35 screenshots](screenshots/README.md) · [Troubleshooting, errors and fixes](../../troubleshooting/threat-hunt/storm-3429/README.md)

Public figures are numbered, privacy-redacted copies of original screenshots. Original evidence remains private.

## References

### Threat intelligence and vendor advisories

- [Microsoft Security Blog: Storm-3429 investigation](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/) — campaign behavior, attack chain, timeline and indicators.
- [Ivanti ITSM Security Incident advisory](https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US) — vendor guidance, credential exposure, revised indicators and mitigation recommendations.

### Microsoft investigation resources

- [Microsoft Defender portal](https://security.microsoft.com) — Advanced Hunting entry point.
- [Microsoft Entra admin center](https://entra.microsoft.com) — application inventory and identity checks.
- [Microsoft Azure Portal](https://portal.azure.com) — subscription resources and activity review.
- [EntraIdSpnSignInEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidspnsigninevents-table) — application identity sign-in fields.
- [GraphAPIAuditEvents table](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-graphapiauditevents-table) — Graph request and audit fields.
- [Microsoft Graph activity logs overview](https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview) — Graph logging coverage and configuration.
- [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) — sign-in and audit record retention.
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) — resource-management activity and logging limitations.
- [Verify Microsoft first-party applications](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in) — application identity verification.
- [Microsoft Defender automatic attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption#disable-user-considerations) — identification of the reviewed Microsoft application ID.
- [Microsoft Work IQ connectors overview](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/work-iq/mcp/overview) — Work IQ application context.
- [Microsoft guidance: secure application identities](https://learn.microsoft.com/en-us/security/saf/scenarios/minimize-damage/ai-enabled-attacks-secure-app-identities) — identity security and mitigation guidance.

### MITRE ATT&CK and incident response

- [MITRE ATT&CK framework](https://attack.mitre.org/) — adversary behavior classification.
- [Campaign technique mapping](mitre-attack/README.md) — all 10 campaign-reported techniques with direct MITRE references and local hunt status.
- [CISA Federal Government Cybersecurity Incident and Vulnerability Response Playbooks](https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf) — incident response procedures.
- [Joint Chiefs of Staff incident categories (CAT 0: Training and Exercises)](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) — training classification reference.

