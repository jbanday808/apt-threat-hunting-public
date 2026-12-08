# Splunk cloud pivots after a network or identity lead

**Search order:** Verify the feed → check the sign-in → look for a later registration by the same user in the same tenant. Search app changes and workload sign-ins separately, then check mailbox records only for a credible lead.

Run each fenced SPL block independently in **Search & Reporting**. Select the authorized tenant/index and exact event-time range in the time picker; replace the example index, sourcetypes and `REPLACE_...` values. These examples assume native Entra or Microsoft 365 JSON in `_raw` (one event, not an export wrapper). Use `spath` on a known event first. Confirm which field is the **directory tenant ID**, not a workspace, subscription or collector ID. Restrict base searches further if your index is shared. These are read-only lookups, not an instruction to ingest production exports.

## 1. Establish coverage and identify a successful device-code sign-in

```spl
index=YOUR_IDENTITY_INDEX sourcetype IN ("entra:signin","entra:noninteractive","entra:audit","entra:workload")
| eval lag_s=_indextime-_time
| stats count min(_time) AS first_epoch max(_time) AS last_epoch perc95(lag_s) AS p95_lag_s by sourcetype
```

Confirm known successes **and failures** from native logs. For the Exchange source, run the same coverage search in `YOUR_OFFICE_INDEX` with its actual sourcetype. Run the [device-code sign-in search](device-code-signins.spl). Copy the native sign-in ID, verified tenant, user **object** ID, app and UTC time. A legitimate CLI or approved device enrollment can also use this flow.

## 2. Check for a subsequent device registration

Anchor the time picker at the successful sign-in through the next two hours. Splunk's `latest` is exclusive; include the upper boundary if matching Sentinel's inclusive two-hour test, then check the exact event timestamps. Keep only the selected tenant and initiating user. Do not confuse a directory device object with an MDE device ID.

```spl
index=YOUR_IDENTITY_INDEX sourcetype=entra:audit
| spath
| eval tenant=lower(coalesce(aadTenantId,tenantId)), actor=lower(coalesce('initiatedBy.user.id','properties.initiatedBy.user.id')), op=lower(coalesce(activityDisplayName,'properties.activityDisplayName',operationName)), outcome=lower(coalesce(result,'properties.result'))
| where tenant=lower("REPLACE_TENANT") AND actor=lower("REPLACE_USER_OBJECT") AND outcome="success" AND (op="register device" OR op="add device")
| spath path=targetResources{} output=flat_targets
| spath path=properties.targetResources{} output=nested_targets
| eval target=coalesce(flat_targets,nested_targets)
| mvexpand target
| spath input=target path=type output=target_type
| spath input=target path=id output=device_object
| where lower(target_type)="device" AND isnotnull(device_object)
| eval audit_id=coalesce('properties.id',id)
| table _time tenant actor op device_object audit_id
```

Check `audit_id` and the enrollment/change ticket in native audit. Record both native IDs and the time delta. A timing pair is a lead, not causal proof. Missing target arrays, alternative event names or app-initiated registrations need separate review.

## 3. Review app changes and workload sign-ins

```spl
index=YOUR_IDENTITY_INDEX sourcetype=entra:audit
| spath
| eval tenant=lower(coalesce(aadTenantId,tenantId)), category_name=lower(coalesce('properties.category',category)), outcome=lower(coalesce('properties.result',result)), op=coalesce('properties.activityDisplayName',activityDisplayName,operationName)
| where tenant=lower("REPLACE_TENANT") AND category_name="applicationmanagement" AND outcome="success" AND match(lower(op),"consent|credential|grant|permission|owner|app role assignment")
| eval audit_id=coalesce('properties.id',id)
| table _time tenant audit_id op _raw
```

Inspect `initiatedBy`, each `targetResources` entry and modified properties, and obtain the **affected service-principal object ID**, not the actor's app/client ID. Look for an approved rotation or grant. Then run:

```spl
index=YOUR_IDENTITY_INDEX sourcetype=entra:workload
| spath
| eval tenant=lower(coalesce(aadTenantId,tenantId)), principal=lower(coalesce('properties.servicePrincipalId',servicePrincipalId)), signin_id=coalesce('properties.id',id), result_code=coalesce('properties.status.errorCode',resultType), resource=coalesce('properties.resourceDisplayName',resourceDisplayName)
| where tenant=lower("REPLACE_TENANT") AND principal=lower("REPLACE_PRINCIPAL_OBJECT")
| table _time tenant principal signin_id result_code resource _raw
```

## 4. Check user sessions and mailbox impact

```spl
index=YOUR_IDENTITY_INDEX sourcetype IN ("entra:signin","entra:noninteractive")
| spath
| eval tenant=lower(coalesce(aadTenantId,tenantId)), actor=lower(coalesce('properties.userId',userId)), signin_id=coalesce('properties.id',id), session=coalesce('properties.sessionId',sessionId), correlation=coalesce('properties.correlationId',correlationId)
| where tenant=lower("REPLACE_TENANT") AND actor=lower("REPLACE_USER_OBJECT")
| table _time sourcetype tenant actor signin_id session correlation _raw
```

```spl
index=YOUR_OFFICE_INDEX sourcetype=o365:management:activity
| spath
| where lower(OrganizationId)=lower("REPLACE_OFFICE_TENANT") AND lower(Workload)="exchange" AND lower(Operation)="mailitemsaccessed" AND lower(MailboxOwnerUPN)=lower("REPLACE_MAILBOX_UPN")
| table _time OrganizationId Id MailboxOwnerUPN UserId ClientIPAddress Operation _raw
```

Separate the mailbox owner from the acting user/app. Confirm Bind vs. Sync and app/session context in native Purview. Shared egress IP and timing alone cannot link a visit to a mailbox access. Document missing session IDs or auditing as gaps; do not report data disclosure from a sign-in or synchronization.
