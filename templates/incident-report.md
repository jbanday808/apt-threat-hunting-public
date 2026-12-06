# Incident report: [title]

[Jump to the completed APT29 incident report example](#complete-example-apt29-informed-incident-report).

Case ID / severity / status / technical lead / incident commander / report timestamp (UTC) / next update.

## Executive summary
What happened? What operations or data are at risk? What is contained? What decision is needed?

## Evidence and timeline
UTC time | observation | source and record ID | confidence | limitation. Separate facts, inference, missing evidence, and alternative explanations. Keep restricted evidence and chain of custody in the approved case system.

## Scope and impact
Affected tenants, people, systems, services and data categories. State date range, sources reviewed, coverage limits, known impact, disposition and attribution confidence separately.

## Response and recovery
Record decisions, approvals, actions taken, rollback, and verification results. Identify remaining risk, rollback conditions and business owner sign-off.

## Corrective actions and handoff
Owner | due date | work | acceptance test | status. Include open questions and next shift’s actions, legal/privacy review where applicable, and closure criteria.


---

## Complete example: APT29-informed incident report

> **Synthetic training case.** No real incident, organization, person, tenant, or clinical data is represented. The IDs, counts, dates, and response outcomes below are fictional. This report illustrates how to document the findings of the [APT29 hunt](../hunts/APT29/README.md); it does not claim that APT29 conducted the incident.

| Report field | Example entry |
| --- | --- |
| Case / hunt | IR-EX-APT29-01 / HUNT-APT29-01 |
| Version / report owner | 1.0 / Cyber Defense technical lead |
| Severity / disposition | High (example classification) / Contained, impact review open |
| Incident commander | Duty incident commander |
| Report timestamp / next update | 2026-12-03 14:00 UTC / 2026-12-03 18:00 UTC |
| Audience | Incident command, IAM, Messaging, DFIR, study owner, Legal/Privacy |
| Distribution | Internal case record only if adapted to a real incident; raw evidence stays in the approved case store |

### Executive summary

The security team confirmed unauthorized use of a researcher's cloud identity and access to one shared clinical-study mailbox. A successful unexpected device-code sign-in, an unapproved device registration, and native Exchange audit records were linked through verified identity and session evidence. The known minimum scope is one identity, one unauthorized directory registration, and one mailbox. The team blocked the identity, revoked Entra sessions, and disabled the unapproved registration. No recurrence was found in the sources and interval reviewed through 13:00 UTC. We have **not** established external disclosure, the original credential or token compromise mechanism, or actor attribution.

**Decision requested:** Continue targeted monitoring, have Messaging and the study owner classify potentially accessed material, and keep impact review open for Legal/Privacy. Approve staged access restoration only after IAM verifies the replacement authentication factors and the owner confirms the approved workflow.

### How the hunt found it

The hypothesis was that an unexpected Entra device-code sign-in would be followed by unauthorized device registration and sensitive cloud access. We compared sample native records with their SIEM copies, ran the [device-code query](../hunts/APT29/queries/01-device-code-signins.kql), used the [registration correlation query](../hunts/APT29/queries/02-device-registration-correlation.kql), and pivoted to [user sessions](../hunts/APT29/queries/06-user-session-pivot.kql) and [mailbox auditing](../hunts/APT29/queries/05-mailbox-access.kql). Correlation on tenant and user object ID narrowed the lead; it did not prove subsequent access. Native workload audit supplied the session context, and the mailbox owner confirmed the access was not an approved workflow. We also checked [application changes](../hunts/APT29/queries/03-application-changes.kql) to test the alternative of independent app-only access.

### Evidence and timeline

All times are UTC on 2026-12-03. Record IDs below are illustrative.

| Time | Finding or decision | Evidence and limitations |
| --- | --- | --- |
| 09:12 | Successful device-code authentication for the researcher. | Entra S-021: matched tenant and user object ID. Success alone did not establish misuse. |
| 09:19 | New device registered to that account. | Entra audit A-087: directory device object identified. No matching MDM record or change ticket. |
| 09:41 | Audit recorded message access in a shared study mailbox. | Purview M-104: Bind activity. Native app/session context linked it to S-021; the shared IP was not used as the join key. |
| 09:54 | Researcher denied initiating the sign-in and enrollment via a verified channel; messaging owner confirmed the session did not match an approved use. | Validation V-004 and V-005. Routine enrollment and legitimate delegated access were checked as alternatives. |
| 10:05 | Incident commander approved high severity and targeted containment. | D-003 and CH-014: block identity, revoke sessions, and disable the unauthorized registration after preserving its directory state. |
| 10:18 | IAM verified blockage of new unauthorized sign-ins; Messaging checked for continued access from the affected session. | V-012. Token or application session revocation was not treated as instantaneous. |
| 13:00 | Rechecked backfilled sign-in and Exchange records; no recurrence in reviewed records from 10:18 through 13:00. | V-013. The hunt did not have complete off-network endpoint visibility. Continue watching for late-arriving events. |

**Evidence handling:** Preserve native exports and relevant query versions in the restricted case store. Record collector, UTC acquisition time, covered period, provider record ID, export SHA-256, and custody transfers. Keep message bodies, identifiers and evidence exports out of GitHub; the sample references above stand in for custody-manifest entries.

### Scope and impact

- **Review window:** 2026-11-19 00:00 through 2026-12-03 13:00 UTC for the affected tenant and identified entities. Entra interactive, noninteractive and directory audit, service-principal sign-ins, and Exchange audit were reviewed for those entities inside available coverage. Mobile/off-network endpoint visibility was incomplete; the finding is not a tenant-wide clearance.
- **Confirmed, high confidence:** One cloud identity used without authorization, one unapproved directory registration, and recorded access to items within one mailbox. A Bind event supports message access, not proof that an attachment was copied, read by a specific person, or sent outside the organization.
- **Unresolved:** Exact root cause and delivery path, full set of potentially exposed data categories, and external disclosure. Study correspondence may contain sensitive material; the study owner and Privacy must verify the categories rather than assume clinical participant records were involved.
- **Not observed in records reviewed:** Unauthorized app grant or credential changes associated with investigated identities, access to a second mailbox, or a link to operational technology. A second sign-in from the same address was explained by shared VPN egress and separate identity records.
- **Attribution:** Unassigned. The unapproved registration is consistent with ATT&CK T1098.005 and remote mailbox access with T1114.002. Those behaviors do not establish APT29 involvement or prove token theft. Track those as separate evidence questions.

### Containment, eradication, and recovery

| Stage | Action and verification | Status |
| --- | --- | --- |
| Containment | IAM blocked the affected user, revoked sessions, and disabled the unapproved registration; verified new sign-in denial and checked workload evidence independently. | Verified in reviewed sources |
| Eradication | Preserve the directory object and audit evidence; review and remove unauthorized authentication methods or registrations as approved. Messaging checks forwarding, delegates, and inbox rules. IAM checks independent app access; a user reset alone does not fix an app-only grant. | Registration disabled; final state review underway |
| Recovery | Re-establish the researcher’s access from an approved managed device after IAM validates credentials and factors. Test legitimate study-mailbox access with its owner and confirm the unauthorized registration stays disabled. | Pending IAM and owner sign-off |
| Backout / escalation | If restoration causes unexpected access, re-block the affected identity and re-escalate. If the business workflow fails, use the approved continuity process rather than re-enabling the unauthorized device. | Approved decision path |

### Corrective actions and handoff

| Owner | Target | Action | Acceptance test |
| --- | --- | --- | --- |
| IAM on-call | 2026-12-03 18:00 UTC | Complete authentication-factor/device review and recommend restore or continued block. | Approved user can authenticate from a managed device; suspect registration cannot authenticate. |
| Messaging / DFIR | 2026-12-04 | Reconcile native audit against SIEM results and enumerate affected records by evidence ID. | Record IDs and access types reconciled; review limits, late-arriving events, and possible data categories documented. |
| Privacy / Legal | 2026-12-04 checkpoint | Assess potential exposure and notification obligations. | Decision or outstanding evidence requirement logged in the restricted case. |
| Detection Engineering | 2026-12-10 | Validate and tune device-code → registration correlation with synthetic data. | Expected case triggers; wrong-tenant, out-of-window, and documented legitimate enrollment examples are handled as designed. |
| IAM Engineering | 2026-12-17 | Evaluate device-code restrictions and review sensitive app grants. | Report-only impact reviewed; legitimate workflows, exceptions, owners and expiry documented before rollout. |

**Next shift:** At 18:00 UTC, reconcile delayed events, confirm the affected session has not resumed, and brief incident command on restoration and impact-review status. Page the incident commander sooner if unauthorized successful access reappears, a privileged identity is implicated, or scope expands to another sensitive workload.

**Closure criteria:** Verify approved access and business workflow recovery; complete impact and Privacy/Legal review or document accepted residual uncertainty; finish the agreed monitoring period with no unexplained access within available coverage; obtain incident commander and business-owner sign-off; assign every corrective action an owner, due date, and verification test. Until then, keep the case **contained, not closed**.

---

## Current TheHive-style IR summary (December 2026)

**Title:** APT29 public-source hunt review: November 2026 reporting  
**Review completed:** December 6, 2026 (UTC)  
**Record type:** Threat-intelligence hunt review. No internal incident was opened for this review.  
**Disposition:** Public-source review complete. Internal validation not performed. Local exposure, compromise, and impact remain unassessed.

| IR field | Completed entry |
| --- | --- |
| Trigger and scope | Reviewed public APT29 campaign reports and distinguished observation dates from publication dates. The review did not access internal log sources or devices. |
| Most recent public sighting found | [CYFIRMA’s December 2 report](https://www.cyfirma.com/research/adversary-unmasked-apt29/) records a November 28 sighting under its Crop Up label. It does not publish enough technical detail for a Crop Up-specific detection. |
| Separate campaign with usable hunt detail | [Sekoia’s November 4 investigation](https://www.sekoia.com/blog/poisoned-source-apt29-watering-holes-targets-mobile-devices-with-n-day-exploits) describes compromised or lookalike websites that targeted iOS and Android visitors. Sekoia assesses the APT29 link with moderate-to-high confidence. The sources reviewed do not connect this operation to Crop Up. |
| Local findings and severity | Not assessed. No local matches, affected systems, data disclosure, or organizational severity can be established from this review. |
| Response actions taken | Public reporting reviewed and documented. The repository maintainer reported adding all **18 published Poisoned Source indicators** (6 domains, 3 IPv4 addresses, and 9 SHA-256 hashes) to Microsoft Sentinel threat intelligence through **Microsoft Defender → Threat intelligence → Intel explorer**. No containment, eradication, recovery, or notifications were performed as part of this review. |
| What the intake confirms | Indicator entry was reported by the repository maintainer; workspace records were not independently verified for this review. Intelligence intake is not a local sighting, detection, or block. |
| Handoff and escalation | Proposed owner: Mobile/Endpoint Security. Verify available mobile and network records, then ask Identity to validate any credible device-linked lead. Escalate if independent evidence corroborates unauthorized activity. |

**Closure decision:** Close the public research task after recording the source findings and the proposed validation steps. Do not close an internal hunt or report “no matches” without searching approved telemetry and documenting its coverage.

[Read the full completed public-source hunt report](../hunts/APT29/public-threat-hunt-2026-12-06.md).
