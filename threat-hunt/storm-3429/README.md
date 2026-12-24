# Storm-3429 | Ivanti ITSM proactive threat hunt

**Author:** James Banday · **Date:** December 24, 2026 HST · **Status:** Completed scoped training hunt; inconclusive overall.

On December 24, 2026 HST, the Cyber Threat Hunter investigated Storm-3429 and the Ivanti IT Service Management (ITSM) security incident using Microsoft Entra ID, Defender Advanced Hunting, Sentinel, Azure Portal and KQL. No matches were found for 26 published IP indicators across 17,023 Microsoft Graph records. No unauthorized application access was confirmed; missing application sign-in IP data limited the assessment. The hunt was documented as **CAT 0: Training and Exercises**.

## 1. Understand the threat and set a hypothesis

Storm-3429 is the cluster Microsoft reported abusing credentials shared with Ivanti IT Service Management (ITSM) integrations. The actor used application identities rather than ordinary user sign-ins; an application credential is a secret allowing software to authenticate without a person entering a password. The available reports concern credential exposure, not a confirmed zero-day. The hunt tests whether published IP indicators or suspicious application activity appear in an authorized Microsoft environment.

**Hypothesis:** A compromised application credential may have enabled unauthorized access, directory discovery, credential changes, Azure resource access or email collection.

[Microsoft campaign report](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/) · [Ivanti advisory](https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US) · [Attack chain and timeline](diagrams/README.md)

![Attack chain](diagrams/attack-chain.png)

## 2. Prepare the tools and scope

| Tool | Purpose |
|---|---|
| Microsoft Defender Advanced Hunting | Search Microsoft security records. |
| Microsoft Sentinel / Log Analytics | Search connected workspace records. |
| Microsoft Entra ID | Check application identities and audit changes. |
| Azure Portal / Resource Manager | Review resource activity and Key Vault inventory. |
| KQL | Filter and count records. |
| MITRE ATT&CK | Describe reported behaviors consistently. |
| TheHive-style report | Record evidence, limitations and next actions. |

1. Sign in to an authorized account at [Microsoft Defender](https://security.microsoft.com).
2. Open **Investigation & response → Hunting → Advanced hunting**; select the appropriate Sentinel workspace if connected.
3. Set the time range to cover December 17, 2026 UTC through the investigation end. The completed hunt ran December 24, 12:29–13:26 HST. KQL dates are UTC; the portal displayed HST. To repeat a fixed-window search, add `| where Timestamp < datetime(2026-12-24 23:27:00)` after the start filter (use `TimeGenerated` for workspace tables). Historical counts can differ because ingestion and retention change.
4. Copy one query at a time from the [query library](queries/README.md), select the entire query and press **Run query**.
5. Save the result, count and time window. Do not change production resources; use approved read-only access.

![Figure 1: defender setup](screenshots/01_defender_setup.png)

## 3. Verify logging coverage

**Run:** [Q01](queries/Q01.kql) · [Q01A](queries/Q01A.kql) · [Q02](queries/Q02.kql) · [Q03](queries/Q03.kql) · [Q03A](queries/Q03A.kql)

**What to look for:** Records, earliest timestamp and latest timestamp. The workspace application and Graph tables returned zero, but Defender-native tables returned records. Audit logs returned 72 records.

| Source | Initial count |
|---|---:|
| Sentinel application sign-ins | 0 |
| Defender application/managed identity sign-ins | 150 |
| Entra AuditLogs | 72 |
| Sentinel Graph activity | 0 |
| Defender Graph API audit | 16,459 |

Counts increased as fresh events arrived. Zero rows do not prove the absence of malicious activity.

![Figure 2: sentinel application signin coverage](screenshots/02_sentinel_application_signin_coverage.png)

![Figure 3: defender application signin coverage](screenshots/03_defender_application_signin_coverage.png)

![Figure 4: entra audit coverage](screenshots/04_entra_audit_coverage.png)

![Figure 5: sentinel graph coverage](screenshots/05_sentinel_graph_coverage.png)

![Figure 6: defender graph coverage](screenshots/06_defender_graph_coverage.png)

## 4. Identify Ivanti integrations

**Run:** [Q04](queries/Q04.kql)

In [Entra admin center](https://entra.microsoft.com), open **Enterprise applications → All applications**, search Ivanti; then **App registrations → All applications**, search Ivanti.

**Finding:** No Ivanti-named sign-ins, enterprise applications or registrations were returned. Ask the application owner about renamed, historical or deleted integrations before excluding exposure.

![Figure 7: ivanti signin name search](screenshots/07_ivanti_signin_name_search.png)

![Figure 8: enterprise apps ivanti search](screenshots/08_enterprise_apps_ivanti_search.png)

![Figure 9: app registrations ivanti search](screenshots/09_app_registrations_ivanti_search.png)

## 5. Check published indicators and application sign-ins

**Run:** [Q05](queries/Q05.kql) · [Q06](queries/Q06.kql) · [Q06A](queries/Q06A.kql) · [Q06B](queries/Q06B.kql) · [Q05A](queries/Q05A.kql). Optional [Q07](queries/Q07.kql) only when application sign-in IPs are available.

**What to look for:** The 26 unique IP indicators from the vendor reports, unfamiliar applications, authentication failures and successful sign-ins. Do not interpret an empty IP field as a clean result.

**Finding:** 150 application sign-ins; 148 error 1000901 and 2 success records, associated with two recognized applications. No IP addresses populated. The Graph check returned 16,904 populated IPs at the coverage check; a later exact IOC search found **0 matches in 17,023 records**. Recognition of an application is not proof each request was authorized.

![Figure 10: application ioc query](screenshots/10_application_ioc_query.png)

![Figure 11: application signin outcomes](screenshots/11_application_signin_outcomes.png)

![Figure 12: application ip coverage](screenshots/12_application_ip_coverage.png)

![Figure 13: graph ip coverage](screenshots/13_graph_ip_coverage.png)

![Figure 16: graph ioc results](screenshots/16_graph_ioc_results.png)

The initial IOC variable error was corrected; see [troubleshooting: IOC variable error](troubleshooting/README.md#ioc-variable-not-recognized) for figures 14–15.

## 6. Review application and credential changes

**Run:** [Q08](queries/Q08.kql) · [Q08A](queries/Q08A.kql) · [Q08B](queries/Q08B.kql) · [Q08C](queries/Q08C.kql) · [Q08D](queries/Q08D.kql)

**What to look for:** New application secrets or certificates, new service principals, permission changes, the initiating actor and the modified property. Check whether the change was approved.

**Finding:** The keyword search returned no rows. Broadening the audit search found 12 application-related operations; a later property view showed 10 property entries on application/service-principal operations. Work IQ creation was consistent with Microsoft JIT provisioning; Microsoft first-party app context was reviewed. No unauthorized credential addition was confirmed. The broader review does not prove every operation was legitimate.

![Figure 17: audit keyword search](screenshots/17_audit_keyword_search.png)

![Figure 18: audit actor target detail](screenshots/18_audit_actor_target_detail.png)

![Figure 19: audit application operations](screenshots/19_audit_application_operations.png)

![Figure 20: audit modified properties](screenshots/20_audit_modified_properties.png)

![Figure 21: work iq verification](screenshots/21_work_iq_verification.png)

## 7. Review directory discovery and application activity

**Run:** [Q09](queries/Q09.kql) · [Q09A](queries/Q09A.kql) · [Q09B](queries/Q09B.kql) · [Q09C](queries/Q09C.kql)

**What to look for:** Unexpected applications requesting users, groups or roles. Confirm unfamiliar IDs with the owner and official first-party documentation; do not assume a missing delegated scope means malicious app-only access.

**Finding:** 80 grouped directory request rows; 53 groups with blank scope. One selected application ID was identified in [Microsoft's official Defender documentation](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption#disable-user-considerations) as Microsoft Defender for Identity-related. It made 2,661 GET requests to Microsoft.DirectoryServices (2,656 HTTP 200; five HTTP 404). No corresponding sign-in was returned; the other groups and request authorization were not fully verified.

![Figure 22: graph directory requests](screenshots/22_graph_directory_requests.png)

![Figure 23: graph scope filtered requests](screenshots/23_graph_scope_filtered_requests.png)

![Figure 24: defender identity enterprise lookup](screenshots/24_defender_identity_enterprise_lookup.png)

![Figure 25: defender identity registration lookup](screenshots/25_defender_identity_registration_lookup.png)

![Figure 26: defender identity signin lookup](screenshots/26_defender_identity_signin_lookup.png)

![Figure 27: defender identity graph requests](screenshots/27_defender_identity_graph_requests.png)

## 8. Review mailbox requests and correlate tokens

**Run:** [Q10](queries/Q10.kql) · [Q10A](queries/Q10A.kql) · [Q11](queries/Q11.kql) · [Q11A](queries/Q11A.kql)

**What to look for:** Unexpected mailbox requests, access without known business purpose, and matching token identifiers between successful sign-ins and Graph requests. HTTP 200 means the request succeeded, not that it was approved.

**Finding:** Three application IDs produced 17 successful mailbox-related GETs (10, 4, 3); delegated scope was present in each group. Token identifiers were populated on 150 sign-ins and 17,621 Graph records at one check. A later scoped comparison found zero matching successful sign-in token IDs among 17,626 Graph records. No direct token link was established; mailbox authorization and the actual contents accessed were not verified.

![Figure 28: graph mailbox requests](screenshots/28_graph_mailbox_requests.png)

![Figure 29: graph mailbox delegated scopes](screenshots/29_graph_mailbox_delegated_scopes.png)

![Figure 30: token coverage](screenshots/30_token_coverage.png)

![Figure 31: token correlation](screenshots/31_token_correlation.png)

## 9. Check Azure Resource Manager and Key Vault

**Run:** [Q12](queries/Q12.kql) · [Q14](queries/Q14.kql) · [Q14A](queries/Q14A.kql). If the corresponding logs are populated, use optional [Q13](queries/Q13.kql) · [Q15](queries/Q15.kql).

1. Open [Azure Portal](https://portal.azure.com) → **Monitor → Activity Log**. Select the authorized subscription and campaign dates.
2. Review unexpected resource changes, role assignments, storage key retrieval, AKS administrator credential requests and VM operations where available. Azure Activity Log does not generally capture read-only discovery; check resource-specific audit logs.
3. Open **Key vaults**, confirm the selected subscription and inventory, and check diagnostic settings and vault audit logs if a vault exists.
4. Record missing coverage rather than creating resources or changing settings during the hunt.

**Finding:** AzureActivity and both Key Vault audit queries returned zero; Activity Log portal showed two older rows outside the campaign window; no active vault was visible in the selected subscription. Historical inventory and resource-specific activity were not assessed.

![Figure 32: azure activity coverage](screenshots/32_azure_activity_coverage.png)

![Figure 33: key vault audit coverage](screenshots/33_key_vault_audit_coverage.png)

![Figure 34: legacy key vault coverage](screenshots/34_legacy_key_vault_coverage.png)

![Figure 35: key vault inventory](screenshots/35_key_vault_inventory.png)

## 10. Determine the hypothesis outcome

![Decision diagram](diagrams/hypothesis.png)

- **TRUE:** Corroborated evidence establishes unauthorized access. Escalate, preserve evidence and follow the approved response process.
- **FALSE:** Sufficient, relevant coverage and validated evidence do not support the scoped hypothesis. Document the negative result and continue monitoring.
- **INCONCLUSIVE (actual outcome):** No compromise was confirmed, but missing application IPs and cloud audit visibility prevent rejection of the full hypothesis. Resolve gaps and reassess.

## 11. Apply the appropriate response

See [seven-step incident response](incident-response/incident-response.md), [MITRE ATT&CK mapping](mitre-attack/README.md) and [mitigations](mitigations/README.md). No production response was performed. If an organization shared relevant credentials with commercial Ivanti ITSM, follow Ivanti's rotation guidance regardless of hunt results. Do not isolate or reimage a computer without endpoint evidence and authorization.

## 12. Document and hand off

- Record the date, scope, log counts, query results, evidence and limitations.
- Assign follow-up owners: Entra sign-in IP coverage, remaining Graph requests, Azure resource logs, integration exposure.
- Report what was confirmed, what was not assessed and the recommended next action.
- Classification: [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51) is a training label, not a confirmed production incident.

[Incident report](incident-response/incident-report.md) · [All KQL queries](queries/README.md) · [All 35 screenshots](screenshots/README.md) · [Troubleshooting, errors and fixes](troubleshooting/README.md)

Public figures are numbered, privacy-redacted copies of original screenshots. Original evidence remains private.
