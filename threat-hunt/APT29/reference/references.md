# APT29 threat hunt references

Use campaign reports for attribution and observed dates. Use platform documentation for query fields, portal steps, and response prerequisites. This index consolidates the sources cited in the [public-source report](../public-threat-hunt-2026-12-06.md), [hunt runbook](../README.md), [ATT&CK mapping](mitre-attack-mapping.md), [Defender indicator walkthrough](../iocs/defender-indicator-guide.md), and [response playbook](../../../incident-response/APT29/incident-response-and-mitigation.md). It also includes technical references used by the downloadable Word runbook.

**Scope:** The CYFIRMA/Crop Up sighting, Sekoia/Poisoned Source, and Microsoft/CaptiveCrunch are separate reporting threads. Publisher reports support campaign context; platform documentation supports the hunt procedures. Neither establishes a local sighting or incident. Use indicator values for log matching only; do not visit or probe listed infrastructure.

**How to use these references:** Vendor threat reports describe observed activity and platform documentation explains tools. For example, use the original report to verify a reported indicator and Microsoft documentation to understand a sign-in field. Neither is a substitute for checking local evidence.

## Campaign intelligence and actor context

- [CYFIRMA: Adversary Unmasked — APT29](https://www.cyfirma.com/research/adversary-unmasked-apt29/) — December 2, 2026 profile with the November 28 Crop Up sighting. The cited profile does not supply campaign-specific technical details for that sighting.
- [Sekoia: Poisoned Source](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) — November 4, 2026 public report for the mobile exposure hypothesis and campaign attribution assessment.
- [Sekoia: published Poisoned Source IOC tables](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits#iocs) — Source of the 18 indicators in the mobile pack.
- [Defensive CVE inventory and malware metadata notes](../iocs/poisoned-source-cves.md) — maps the eight distinct vulnerabilities in Sekoia's delivered variants to the CVE records; distinguishes unused kit options.
- [Microsoft Threat Intelligence: CaptiveCrunch](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/) — July 31, 2026 report and October 5 update, for the separate Storm-2945 campaign.
- [Microsoft: CaptiveCrunch indicators of compromise](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/#indicators-of-compromise) — Source of the 17 indicators in the CaptiveCrunch pack.
- [Microsoft: Midnight Blizzard responder guidance (2024)](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/) — Historical cloud identity and OAuth response context, not evidence from the current mobile campaign.
- [MITRE ATT&CK: APT29 (G0016)](https://attack.mitre.org/groups/G0016/) — Group aliases, public activity and technique context.

## ATT&CK techniques used in the mapping

- [T1078.004 — Valid Accounts: Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/)
- [T1528 — Steal Application Access Token](https://attack.mitre.org/techniques/T1528/)
- [T1098.005 — Account Manipulation: Device Registration](https://attack.mitre.org/techniques/T1098/005/)
- [T1098.001 — Account Manipulation: Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/)
- [T1114.002 — Email Collection: Remote Email Collection](https://attack.mitre.org/techniques/T1114/002/)
- [T1189 — Drive-by Compromise](https://attack.mitre.org/techniques/T1189/)
- [T1539 — Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/)
- [T1550.004 — Use Alternate Authentication Material: Web Session Cookie](https://attack.mitre.org/techniques/T1550/004/)

## Entra, Microsoft 365 and log analysis

- [Azure Monitor: SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- [Azure Monitor: AuditLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/auditlogs)
- [Azure Monitor: AADServicePrincipalSignInLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs)
- [Azure Monitor: OfficeActivity](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/officeactivity)
- [Microsoft Purview: Investigate with MailItemsAccessed](https://learn.microsoft.com/en-us/purview/audit-log-investigate-accounts)
- [Microsoft Entra: View activity logs of application permissions](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs) — Referenced in the Word runbook.
- [Azure Monitor: Query and analyze Log Analytics data](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-analytics-tutorial)
- [Azure CLI: az monitor log-analytics query](https://learn.microsoft.com/en-us/cli/azure/monitor/log-analytics#az-monitor-log-analytics-query)
- [Azure PowerShell: Invoke-AzOperationalInsightsQuery](https://learn.microsoft.com/en-us/powershell/module/az.operationalinsights/invoke-azoperationalinsightsquery?view=azps-17.1.0)
- [Splunk: Search time modifiers](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.6/time-format-variables-and-modifiers/time-modifiers) — Event-time and index-time reference for the SPL walkthrough.

## Defender XDR Advanced Hunting

- [Microsoft: Advanced Hunting overview](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview) — Scope, lookback and query limits.
- [Microsoft: Guided and advanced hunting modes](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-modes)
- [Microsoft Defender schema: DeviceNetworkEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)
- [Microsoft Defender schema: DeviceInfo](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table)
- [Microsoft Defender schema: DeviceFileEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)
- [Microsoft Defender schema: DeviceProcessEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) and [DeviceTvmSoftwareVulnerabilities](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicetvmsoftwarevulnerabilities-table) — process execution versus current software posture.
- [Microsoft: Advanced Hunting with Sentinel data](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-microsoft-defender)
- [Microsoft Defender portal](https://security.microsoft.com) — Sign-in entry point, not an intelligence source.

## Indicator intake, detection and endpoint enforcement

- [Microsoft: Create a STIX object in Intel explorer](https://learn.microsoft.com/en-us/defender-xdr/threat-intelligence-explorer#create-a-stix-object)
- [Microsoft Sentinel: Import threat intelligence from a file](https://learn.microsoft.com/en-us/azure/sentinel/indicators-bulk-file-import?tabs=defender-portal#select-an-import-template-for-your-threat-intelligence)
- [Microsoft Sentinel: Match threat indicators in analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/use-threat-indicators-in-analytics-rules)
- [Defender for Endpoint: Manage indicators](https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage)
- [Defender for Endpoint: IP and domain indicators](https://learn.microsoft.com/en-us/defender-endpoint/indicator-ip-domain)
- [Defender for Endpoint: File indicators](https://learn.microsoft.com/en-us/defender-endpoint/indicator-file)
- [FIRST: Traffic Light Protocol](https://www.first.org/tlp/) — Sharing labels; TLP:CLEAR replaced legacy TLP:WHITE.

## Incident response and mitigation

- [NIST SP 800-61 Rev. 3: Incident Response Recommendations and Considerations](https://csrc.nist.gov/pubs/sp/800/61/r3/final) — CSF 2.0 incident response guidance.
- [Microsoft Entra: Emergency user access revocation](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- [Microsoft Entra: Restrict device-code flow for Teams devices](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow)

- [Microsoft: How to protect against CaptiveCrunch](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/#how-to-protect-against-captivecrunch-activity)
- [Microsoft Entra: Block authentication flows with Conditional Access](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows)
- [Microsoft Entra: Require phishing-resistant MFA for administrator roles](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa)
- [Microsoft Entra ID Protection: Risk policies](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies)
- [Exchange Online: Role Based Access Control for Applications](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac)
- [Microsoft Intune: Device compliance policies](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview)
