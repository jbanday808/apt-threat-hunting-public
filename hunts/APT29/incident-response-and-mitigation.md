# APT29-informed incident response and mitigation

Use this playbook for suspected unauthorized Entra or Microsoft 365 access. You do not need to attribute an incident to APT29 before escalating or containing it. Follow the organization’s approved authority, safety, evidence and change-control procedures.

## 1. Triage and declare

- **One odd sign-in:** open a case. Check native logs, baseline, known Teams/CLI enrollment workflows and change records; confirm with the user through a known channel.
- **Unauthorized registration or app change plus suspicious successful activity:** page the duty incident commander and IAM or application owner. Record the start time, entities, reason for escalation and decision owner.
- **Active sensitive-mailbox access, privileged identity, significant evidence of broader access, or impact to regulated operations:** use the major-incident process. Bring in DFIR, cloud/messaging, Legal/Privacy and, where relevant, plant operations and Quality. Start a decision log and agree on next update time.

## 2. Preserve and scope

1. Export the native Entra interactive, noninteractive, directory audit and workload identity events for authorized entities. Capture tenant and record IDs, user/app/resource IDs, timestamps, authentication method, known grants and relevant before/after state. Preserve the native exports in a restricted evidence store with hashes, collector and collection time. Do not wait for a full export if urgent approved containment is needed.
2. Pull Purview Exchange audit (including MailItemsAccessed when available) and relevant SharePoint or OneDrive events. Separate mailbox owner from acting identity. Distinguish message access from folder synchronization; do not equate either with confirmed external disclosure.
3. Expand by stable identity, device and application identifiers. A shared IP is a lead, not a match. Record coverage and ingestion gaps. Pivot to endpoint, proxy, VPN or Zeek only when the case provides a defensible link. Ask DFIR to decide whether volatile evidence is needed before reboot or reimage.
4. For manufacturing or lab access, review authorized remote-access and boundary records with the system owner. Do not probe or isolate production control systems unilaterally; involve operations and Quality.

## 3. Contain and eradicate

| Finding | Authorized response | Verify |
| --- | --- | --- |
| Compromised user or session | Block or restrict sign-ins; revoke sessions; reset compromised credentials and re-register suspect authentication methods as appropriate. Review active application sessions separately. | Confirm denial of new sign-ins and check that affected workload activity stops; revocation is not instant for every session or application. |
| Unauthorized registered device | Preserve directory/ownership and MDM evidence; disable device access and remove unauthorized registration as approved. Isolate the endpoint via EDR if evidence supports it. | Confirm the device loses access; verify the known-good device and enrollment flow still work. |
| Unauthorized app, consent or credential | Preserve grants/credential metadata. Remove the unauthorized permission or credential, rotate affected credentials, and restrict or disable the service principal as approved. Stage an alternative if a critical integration depends on it. | Check for new sign-ins and resource access by the app; test dependent workflows using approved credentials. |
| Malicious mailbox persistence | Review forwarding, inbox rules and delegate assignments. Remove only unauthorized changes after preserving evidence and checking with messaging owners. | Confirm affected settings match approved state and no unauthorized delivery continues. |

Document who authorized each change, its UTC time, intended blast radius, rollback and observed result.

## 4. Recover and mitigate

- Restore user/service access in stages using known-good devices and approved identities. Require the business owner to verify critical workflows before closing.
- Inventory legitimate uses of device code flow. Evaluate restrictions in report-only mode, review sign-in impact, then roll out in stages with explicitly scoped, time-limited exceptions and emergency-access safeguards. Test legitimate workflows and denied test cases.
- Review app consent, privileges, ownership and credential rotation. Track app grants with application owners and alert separately on suspicious first use after a change.
- Test account/device/app correlation with synthetic or approved sanitized log replays. Add ingestion lag and dropped-event monitoring so missing telemetry is visible.
- Agree on a watch period and measures of recovery: no unexplained access or new persistence in reviewed records, functioning critical workflows, validated detections, and assigned open risks. Legal/Privacy owns any notice decision. Do not paste investigation evidence into GitHub.

References: [Microsoft: Midnight Blizzard responder guidance](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/), [Microsoft: Emergency Entra access revocation](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access), [Microsoft: Restrict device code flow for Teams devices](https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-teams-devices-device-code-flow), [NIST: SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final).
