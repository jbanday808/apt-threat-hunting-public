# APT29-informed incident response and mitigation

Use this playbook for suspected unauthorized Entra, Microsoft 365, or related endpoint access. Follow approved authority, evidence handling, safety, and change-control procedures. Do not wait for attribution to escalate or contain corroborated unauthorized activity.

## Full incident response lifecycle

The seven phases below are the playbook’s operational sequence, not the phase names in [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), which integrates incident response throughout CSF 2.0. Phases can overlap. Do not delay urgent, authorized containment to complete evidence collection.

**Status boundary:** The [public-source hunt report](public-threat-hunt-2026-12-06.md) records public reporting and the maintainer-reported entry of 18 Poisoned Source indicators into threat intelligence. No local incident was confirmed. This playbook describes what responders would do if internal evidence warrants action.

### 1. Preparation

1. Assign the incident commander and SOC/DFIR, Identity, Messaging, Endpoint/Mobile, and service owners. Confirm response authority, escalation paths, Legal/Privacy ownership, and a backup communication channel.
2. Verify authorized Entra, Purview, endpoint, mobile and network coverage. Compare a known native record with its SIEM copy and document permissions, retention, ingestion delay, and off-network gaps.
3. Prepare the restricted case and evidence store, decision log, UTC timeline, known-good administrative access, and approved rollback procedures.

**Record:** Owners, scope, visibility gaps, and who can authorize changes.

### 2. Detection

- Open a triage case for a credible alert, user report, or hunt lead. Record the source, UTC time, query version, coverage, and original record IDs. Use the [APT29 hunt runbook](README.md) to compare device-code sign-ins, registrations, application changes, and mailbox activity as relevant.
- Verify the native event and compare it against approved enrollments, application activity, and owner explanations. For mobile leads, distinguish DNS resolution, blocked browsing, and an allowed connection. A stored IOC or one matching event is a lead, not a confirmed incident.

**Record:** What triggered the review and whether the signal is benign, inconclusive, or ready for deeper analysis.

### 3. Analysis

1. Export the native Entra interactive, noninteractive, directory audit and workload identity events for authorized entities. Capture tenant and record IDs, user/app/resource IDs, timestamps, authentication method, known grants and relevant before/after state. Preserve the native exports in a restricted evidence store with hashes, collector and collection time. Do not wait for a full export if urgent approved containment is needed.
2. Pull Purview Exchange audit (including MailItemsAccessed when available) and relevant SharePoint or OneDrive events. Separate mailbox owner from acting identity. Distinguish message access from folder synchronization; do not equate either with confirmed external disclosure.
3. Expand by stable identity, device and application identifiers. A shared IP is a lead, not a match. Record coverage and ingestion gaps. Pivot to endpoint, proxy, VPN or Zeek only when the case provides a defensible link. Ask DFIR to decide whether volatile evidence is needed before reboot or reimage.
4. For manufacturing or lab access, review authorized remote-access and boundary records with the system owner. Do not probe or isolate production control systems unilaterally; involve operations and Quality.

**Escalation criteria:**

- **One odd sign-in:** continue triage. Check native logs, baseline, known Teams/CLI enrollment workflows and change records; confirm with the user through a known channel.
- **Unauthorized registration or app change plus suspicious successful activity:** page the duty incident commander and IAM or application owner. Record the start time, entities, reason for escalation and decision owner.
- **Active sensitive-mailbox access, privileged identity, significant evidence of broader access, or impact to regulated operations:** use the major-incident process. Bring in DFIR, cloud/messaging, Legal/Privacy and, where relevant, plant operations and Quality. Start a decision log and agree on next update time.

**Record:** Confirmed and suspected scope, separate data-disclosure and attribution findings, confidence, evidence gaps, severity rationale, and decision owner.

### 4. Containment

| Finding | Authorized short-term action | Verification |
| --- | --- | --- |
| Suspect account or session | Restrict sign-ins and revoke sessions as approved. Review active application sessions separately. | Confirm new sign-ins are denied and check that suspect workload activity stops; application sessions may not end immediately. |
| Unauthorized device | Preserve directory/ownership and management records, then restrict access or isolate the identified device when warranted. | Verify target access is denied and approved devices still work. |
| Unauthorized application activity | Restrict the affected service principal as approved and stage alternatives for critical integrations. | Verify suspect sign-ins and resource access stop without disrupting required business workflows. |
| Active unauthorized mailbox access or forwarding | Coordinate targeted restrictions with Messaging after preserving the relevant settings. | Check workload records for ongoing unauthorized access or delivery. |

**Record:** Approver, operator, UTC time, affected scope, business impact, rollback, and result. Coordinate with operations and Quality before touching regulated manufacturing, lab, or control systems.

### 5. Eradication

1. Remove confirmed unauthorized device registrations, credentials, authentication methods, app grants, mailbox rules, forwards, or delegates. Preserve before/after evidence and rotate affected secrets through approved procedures.
2. Address the verified entry point or persistence mechanism. Have the endpoint owner and DFIR approve any patch, cleanup, rebuild, or device reset. Keep unverified root cause separate.
3. Compare cleaned state with the approved baseline and check for re-created persistence. If it returns, re-contain and reassess scope.

**Record:** What was removed, verification evidence, and remaining gaps or exceptions with owners.

### 6. Recovery

1. Restore approved access in stages using verified identities and known-good devices. Have business owners test critical workflows.
2. Monitor identity, workload and endpoint records during the agreed watch window. Include late arrivals and roll back or re-contain if unexplained access resumes.
3. Require incident command and the service owner to sign off on recovery or accept residual risks. Legal/Privacy owns any notification decision.

**Record:** Restoration evidence, observed coverage and recurrence checks, open risks, and sign-off.

### 7. Lessons Learned (Post-Incident Activity)

1. Review the timeline with the responders and service owners. Identify what helped or delayed detection, evidence collection, containment, and restoration. If the work was only a hunt, record hunt lessons without calling it a confirmed incident.
2. Give each corrective action an owner, due date, and measurable acceptance test. Examples: review app grants and rotation, close mobile telemetry gaps, monitor ingestion delay, or evaluate device-code restrictions in report-only mode with tested emergency access and scoped exceptions.
3. Update the playbook and detections, verify changes with approved benign or synthetic records, and track actions to closure. Keep original evidence in the restricted case, not GitHub.

References: [Microsoft: Midnight Blizzard responder guidance](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/), [Microsoft: Emergency Entra access revocation](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access), [Microsoft: Restrict device code flow for Teams devices](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow), [NIST: SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
