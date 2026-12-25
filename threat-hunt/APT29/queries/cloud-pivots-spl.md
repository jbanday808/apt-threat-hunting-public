# Splunk cloud pivots after a network or identity lead

**Run one block at a time in Search & Reporting.** Replace the example index, sourcetypes and `REPLACE_...` values. Use the approved UTC window and scope shared indexes to the authorized tenant before searching. Validate field mappings against one native JSON event; these examples expect one Entra or Microsoft 365 event per `_raw`, not a batch wrapper. Use the [SPL1 JSON functions](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.1/evaluation-functions/json-functions) for array fields.

Each example below has a separate runnable file with a plain-English explanation for every line. [See the complete SPL library](README.md#download-the-annotated-spl-files).

**What is a pivot?** A pivot is the next investigative search based on a useful finding. For example, after identifying a recorded sign-in, an analyst can review related authorized account activity in the same period. A related record needs independent validation.

## 1. Establish coverage and identify a successful device-code sign-in

[Open the annotated SPL file](cloud/01-identity-feed-coverage.spl).

```spl
index=YOUR_IDENTITY_INDEX sourcetype IN ("entra:signin","entra:noninteractive","entra:audit","entra:workload")
| stats count min(_time) AS first_epoch max(_time) AS last_epoch perc95(eval(_indextime-_time)) AS p95_lag_s BY sourcetype
```

**What it does:** Counts identity events per source and reports the time range and 95th-percentile ingestion delay.

Check counts, the event-time range and indexing delay. Verify a known success and failure against the native logs. For Exchange, substitute the Office index and sourcetype. Then run [device-code sign-ins](device-code-signins.spl) and copy the UTC time, native sign-in ID, Entra tenant ID and user **object** ID for your lead. A successful device-code sign-in can be legitimate.

## 2. Check for a subsequent device registration

Set the time picker from the sign-in through two hours later. Splunk excludes the end bound. To include the exact two-hour mark, extend the picker far enough to include it and then check the native timestamps; keep only registrations at or after sign-in and within two hours.

[Open the annotated SPL file](cloud/02-device-registration-follow-up.spl).

```spl
index=YOUR_IDENTITY_INDEX sourcetype=entra:audit
| spath
| eval tenant=coalesce(aadTenantId,tenantId), actor=coalesce('initiatedBy.user.id','properties.initiatedBy.user.id'),
       op=coalesce(activityDisplayName,'properties.activityDisplayName',operationName)
| where lower(tenant)=lower("REPLACE_TENANT") AND lower(actor)=lower("REPLACE_USER_OBJECT")
    AND lower(coalesce(result,'properties.result'))="success" AND in(lower(op),"register device","add device")
| eval target=coalesce(json_array_to_mv(json_extract(_raw,"targetResources")),
                       json_array_to_mv(json_extract(_raw,"properties.targetResources")))
| mvexpand target
| eval device=json_extract(target,"id"), audit_id=coalesce('properties.id',id)
| where lower(json_extract(target,"type"))="device" AND isnotnull(device)
| table _time tenant actor op device audit_id
```

**What it does:** Finds relevant successful audit activity initiated by the specified user in the selected tenant.

Verify the audit ID, directory device object and enrollment ticket. Close timing is a lead, not proof of cause. Check the tenant’s operation names separately; this search does not cover app-initiated registrations or alternate action names.

## 3. Review app changes and workload sign-ins

**App changes:** Look for successful credential, permission, consent, role, or owner changes.

[Open the annotated SPL file](cloud/03-app-change-audit.spl).

```spl
index=YOUR_IDENTITY_INDEX sourcetype=entra:audit
| spath
| eval tenant=coalesce(aadTenantId,tenantId), op=coalesce('properties.activityDisplayName',activityDisplayName,operationName)
| where lower(tenant)=lower("REPLACE_TENANT") AND lower(coalesce('properties.result',result))="success"
    AND lower(coalesce('properties.category',category))="applicationmanagement"
    AND match(lower(op),"consent|credential|grant|permission|owner|app role assignment")
| table _time tenant op _raw
```

**What it does:** Filters successful application-management changes for the selected tenant.

**Workload sign-ins:** From the original audit record, confirm the change with its owner and copy the **affected service-principal object ID**, not the actor’s or application’s client ID. Check that principal separately.

[Open the annotated SPL file](cloud/04-workload-sign-ins.spl).

```spl
index=YOUR_IDENTITY_INDEX sourcetype=entra:workload
| spath
| eval tenant=coalesce(aadTenantId,tenantId), principal=coalesce('properties.servicePrincipalId',servicePrincipalId)
| where lower(tenant)=lower("REPLACE_TENANT") AND lower(principal)=lower("REPLACE_PRINCIPAL_OBJECT")
| table _time tenant principal _raw
```

**What it does:** Shows workload sign-in events for the selected service principal and tenant.

Read the native audit/sign-in IDs, result code and resource in the original events. A workload sign-in alone does not establish resource access.

## 4. Check user sessions and mailbox impact

**User sessions:** Find interactive and non-interactive records for the same tenant and user object ID.

[Open the annotated SPL file](cloud/05-user-session-pivot.spl).

```spl
index=YOUR_IDENTITY_INDEX sourcetype IN ("entra:signin","entra:noninteractive")
| spath
| eval tenant=coalesce(aadTenantId,tenantId), actor=coalesce('properties.userId',userId)
| where lower(tenant)=lower("REPLACE_TENANT") AND lower(actor)=lower("REPLACE_USER_OBJECT")
| table _time sourcetype tenant actor _raw
```

**What it does:** Reviews interactive and noninteractive sign-ins for the specified user in that tenant.

**Mailbox activity:** Search for the mailbox owner in the Office tenant. The acting user or app can be different from the owner.

[Open the annotated SPL file](cloud/06-mailbox-access-pivot.spl).

```spl
index=YOUR_OFFICE_INDEX sourcetype=o365:management:activity
| spath
| search Workload=Exchange Operation=MailItemsAccessed
| where lower(OrganizationId)=lower("REPLACE_OFFICE_TENANT") AND lower(MailboxOwnerUPN)=lower("REPLACE_MAILBOX_UPN")
| table _time Id MailboxOwnerUPN UserId ClientIPAddress _raw
```

**What it does:** Looks for Exchange mailbox-access records for the selected mailbox and tenant.

Confirm native session and correlation IDs and Bind versus Sync in Purview. A shared IP or close timestamp does not link a session to mailbox activity. Missing records limit your conclusion; sign-in or synchronization does not prove disclosure. Keep original IDs and raw events in the approved case system, not GitHub.
