# TheHive-style hunt report: Storm-3429 / Ivanti ITSM

**Category:** [CAT 0: Training and Exercises](https://www.jcs.mil/Portals/36/Documents/Library/Manuals/m651001.pdf#page=51), used as a training label only. No production incident, incident severity or threat-actor attribution was confirmed.

**Summary:** On December 24, 2026 HST, the Cyber Threat Hunter investigated Storm-3429 and the Ivanti IT Service Management (ITSM) security incident using Microsoft Entra ID, Defender Advanced Hunting, Sentinel, Azure Portal and KQL. No matches were found for 26 published IP indicators across 17,023 Microsoft Graph records. No unauthorized application access was confirmed; missing application sign-in IP data limited the assessment. The hunt was documented as **CAT 0: Training and Exercises**.

**What is an incident report?** An incident report is a written record of a cybersecurity investigation. For example, an analyst can document a suspicious sign-in, the supporting evidence and the next action. A public-source or training report must not be presented as a confirmed production incident.

**How to read the results:** A finding describes what the available records showed. A limitation describes what could not be established. For example, a recorded file reference does not prove that the file ran.

## The 5 Ws

- **Who:** Cyber Threat Hunter, conducting authorized training; no adversary identified locally.
- **What:** Reviewed cloud application sign-ins, directory changes, Microsoft Graph requests, token correlation and Azure resource visibility.
- **When:** December 24, 2026, 12:29–13:26 HST (22:29–23:26 UTC); queries began December 17 UTC.
- **Where:** One authorized Microsoft environment; private identifiers omitted.
- **Why:** Determine whether evidence supported Storm-3429-related unauthorized application access.

## Evidence and limitations

| Check | What was found | What remains unknown |
|---|---|---|
| Application sign-in | 150 records, 148 errors and 2 successes, two recognized apps | 150/150 lacked IP addresses; exact IP comparison inconclusive |
| Microsoft Graph IOC | 0 exact matches of 26 indicators in 17,023 rows | Covers only those IPs and records |
| Ivanti integration | No matching names in available sign-ins or portal searches | Renamed, removed or historical integrations not excluded |
| Audit changes | 72 rows; 12 application-related operations; 10 property entries reviewed | No unauthorized addition confirmed; all changes not independently validated |
| Directory requests | 80 groups; 53 groups blank scope; one documented Microsoft ID reviewed: 2,656 HTTP 200 and 5 HTTP 404 | Other groups and individual requests not independently verified |
| Mailbox requests | 17 successful GETs across 3 apps; delegated scope present | Authorization and message contents unverified |
| Token correlation | Zero matches among 17,626 Graph records against available successful sign-in tokens | No direct link established; does not exclude unauthorized access |
| Azure / Key Vault | Zero queried rows; no active vault visible in selected subscription | Resource discovery and historical activity remain unassessed |

See [walkthrough and evidence figures](../../threat-hunt/storm-3429/README.md) for the investigation sequence. No production response or remediation action was taken.

**Disposition:** Completed scoped hunt; overall **INCONCLUSIVE**. High confidence in the 17,023-row exact IP comparison; insufficient coverage for the full hypothesis. Confirmed local ATT&CK techniques: none. See [mapping](../../threat-hunt/storm-3429/mitre-attack/README.md).

**Next action:** Verify application IP telemetry, validate remaining application/Graph activity and check Azure resource-specific logging. Confirm exposure with the integration owner; rotate relevant credentials under approved procedures if advised by Ivanti.

**Handoff:** “No published IP matches in 17,023 Graph records. Application sign-in IPs were missing; no unauthorized access was confirmed. Follow up on coverage and integration exposure.”

[Hunt walkthrough](../../threat-hunt/storm-3429/README.md) · [Response guide](incident-response.md) · [Mitigations](mitigations/README.md)
