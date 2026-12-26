# APT29-informed incident response and mitigation

Use this playbook for suspected unauthorized Entra, Microsoft 365, or related endpoint access. Follow approved authority, evidence handling, safety, and change-control procedures. Do not wait for attribution to escalate or contain corroborated unauthorized activity. If you have only a public indicator or one unverified match, use the [hunt validation checklist](../../threat-hunt/APT29/reference/hunt-validation-checklist.md) before declaring an incident.

**What is incident response?** Incident response is a step-by-step process used to investigate and address a security incident. For example, a verified compromised computer may be isolated with approval and restored from clean evidence-backed backups. A recommendation is not a completed response action.

**What are mitigations?** Mitigations are protective measures that reduce the likelihood or impact of a security incident. For example, an organization can review unnecessary access permissions or apply security updates. The effectiveness of a change needs to be verified.

## Full incident response lifecycle

The seven phases below are the playbook’s operational sequence, not the phase names in [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), which integrates incident response throughout CSF 2.0. Phases can overlap. Do not delay urgent, authorized containment to complete evidence collection.

**Status boundary:** The [public-source hunt report](../../threat-hunt/APT29/public-threat-hunt-2026-12-06.md) records public reporting and the maintainer-reported entry of 18 Poisoned Source indicators into threat intelligence. No local incident was confirmed. This playbook describes what responders would do if internal evidence warrants action.

### 1. Preparation

1. Assign the incident commander and SOC/DFIR, Identity, Messaging, Endpoint/Mobile, and service owners. Confirm response authority, escalation paths, Legal/Privacy ownership, and a backup communication channel.
2. Verify authorized Entra, Purview, endpoint, mobile and network coverage. Compare a known native record with its SIEM copy and document permissions, retention, ingestion delay, and off-network gaps.
3. Prepare the restricted case and evidence store, decision log, UTC timeline, known-good administrative access, and approved rollback procedures.

**Record:** Owners, scope, visibility gaps, and who can authorize changes.

### 2. Detection

- Open a triage case for a credible alert, user report, or hunt lead. Record the source, UTC time, query version, coverage, and original record IDs. Use the [APT29 hunt runbook](../../threat-hunt/APT29/README.md) to compare device-code sign-ins, registrations, application changes, and mailbox activity as relevant.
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

For work that continues across shifts, use the [shift-turnover checklist and handoff template](../../threat-hunt/APT29/reference/hunt-validation-checklist.md#4-conducting-a-good-turnover) to record the last verified checkpoint, the next owner, and what should trigger escalation.

## Microsoft-based mitigation

These are recommended controls, not changes made during this public-source hunt. Microsoft’s [CaptiveCrunch guidance](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/#how-to-protect-against-captivecrunch-activity) informs the travel and identity controls. Its [2024 Midnight Blizzard guidance](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/#defense-and-protection-guidance) informs the separate app and mailbox controls. The mobile controls apply Microsoft Intune guidance to the **Sekoia Poisoned Source** hypothesis; they are not a Microsoft attribution or evidence of local compromise.

| Priority | Mitigation | Owner and acceptance check |
| --- | --- | --- |
| 1 | **Restrict device-code sign-ins where not needed.** Inventory legitimate use in Entra sign-in logs, then pilot a default-block policy in **report-only**. Review both the authentication protocol and original transfer method so later device-code-derived sessions are not missed. Preserve tested emergency access and only the necessary exceptions. For Teams devices, follow Microsoft’s documented resource-account and Device Registration Service exclusions; required Teams device-account exceptions may be persistent and should be audited. [Block authentication flows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-block-authentication-flows) · [Teams rollout and exceptions](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow) | **Identity.** Before enforcement, verify expected provisioning and reauthentication, expected report-only blocks, and a usable emergency path. Record exception owners and a rollback plan. |
| 2 | **Strengthen privileged sign-ins.** Require phishing-resistant authentication such as approved passkeys or security keys for administrator roles where supported, and evaluate Entra ID Protection sign-in risk policies where licensed. Keep the device-code restriction separate; MFA is not a substitute for it. [Phishing-resistant MFA](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa) · [Risk-based policies](https://learn.microsoft.com/en-us/entra/id-protection/howto-identity-protection-configure-risk-policies) | **Identity/SOC.** Confirm approved admin methods work and inspect policy decisions in sign-in logs before expanding scope. |
| 3 | **Reduce exposure on guest networks.** Prefer approved private connectivity for travel. Never reuse corporate credentials on guest-network registration pages. Teach users to report fake verification prompts and to get updates through approved OS or software channels, not captive portals. [Microsoft’s travel guidance](https://www.microsoft.com/en-us/security/blog/2026/07/31/captivecrunch-midnight-blizzard-targets-travelers-worldwide-for-malware-delivery-and-credential-theft/#how-to-protect-against-captivecrunch-activity) | **Endpoint/Security Awareness.** Test managed devices on approved travel connectivity and make sure staff can report a suspicious prompt without interacting with it. |
| 4 | **Review OAuth apps and mailbox access.** Inventory privileged service principals, app-only permissions, credentials, grants, and owners. Confirm business need before removing excess access. For apps that need mailbox access, scope them to approved mailboxes using Exchange Online Application RBAC where supported. Review existing unscoped Entra grants too; scoped RBAC does not narrow an overlapping unscoped grant. [Microsoft responder guidance](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/#defense-and-protection-guidance) · [Exchange Online Application RBAC](https://learn.microsoft.com/en-us/exchange/permissions-exo/application-rbac) | **Identity/Messaging.** Record approval and test both an allowed mailbox and a mailbox that should be out of scope. Verify critical app workflows still function. |
| 5 | **Reduce mobile exposure.** Keep managed mobile OS and browsers supported and patched. Use Intune compliance and Conditional Access where appropriate for protected resources. Track unmanaged or out-of-scope devices as coverage gaps. [Intune compliance](https://learn.microsoft.com/en-us/intune/device-security/compliance/overview) | **Mobile/Endpoint.** Verify minimum OS coverage and pilot access for compliant and noncompliant devices. Record devices the controls cannot assess. |
| If unauthorized access is corroborated | **Contain identity and workload sessions.** Preserve evidence as urgency permits. With approval, restrict the affected identity and revoke Entra sessions; coordinate separately with application owners for sessions issued by the app. Do not assume a password reset or Entra revocation ends every workload session. [Microsoft emergency revocation guidance](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access) | **Incident Command/Identity/Messaging.** Check both new sign-ins and native workload events for continued unauthorized activity. Escalate if activity resumes. |

**Control validation:** Confirm the approved tenant and affected groups, pilot changes, record the approver and rollback steps, and check both allowed and denied cases. Revisit coverage gaps before reporting success. Adding the 18 published Poisoned Source indicators to Intel explorer was threat-intelligence intake. A separate, validated [Sentinel analytics rule](https://learn.microsoft.com/en-us/azure/sentinel/use-threat-indicators-in-analytics-rules) is needed if indicator matching is part of an alerting workflow; storing an indicator does not enable blocking.

References: [Microsoft: Midnight Blizzard responder guidance](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/), [Microsoft: Emergency Entra access revocation](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access), [Microsoft: Restrict device code flow for Teams devices](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow), [NIST: SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
