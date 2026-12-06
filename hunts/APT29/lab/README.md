# APT29 practice test, explained line by line

This example answers one question: **Can the query pair the right sign-in with a nearby device registration without mixing up people, organizations, or timing?** It uses made-up records written into the query. It does not look at real accounts or connect to a live security system.

## Read the query

Open [correlation-smoke-test.kql](correlation-smoke-test.kql). A **tenant** is the organization boundary in this example. **UTC** is the common time used for all records. A **join** pairs entries from two lists when specified information matches.

| Line | Query instruction | Plain-English meaning |
| ---: | --- | --- |
| 1 | `let S = datatable(Tenant:string, UserId:string, SignInId:string, STime:datetime) [` | Make a small, fictional sign-in list called **S**. Each row contains the organization, person, sign-in record number, and time. |
| 2 | `"lab-a", "u1", "S-021", datetime(2026-01-01 09:12:00),` | Add the first sign-in: person **u1** in **lab-a** at **09:12 UTC**, record **S-021**. |
| 3 | `"lab-a", "u2", "S-022", datetime(2026-01-01 09:13:00)` | Add a second sign-in: person **u2** in **lab-a** at **09:13 UTC**, record **S-022**. |
| 4 | `];` | Finish the sign-in list. |
| 5 | `let R = datatable(Tenant:string, UserId:string, AuditId:string, RTime:datetime) [` | Make a second fictional list called **R** for device registration records. It stores the organization, person, audit record number, and time. |
| 6 | `"lab-a", "u1", "A-087", datetime(2026-01-01 09:19:00),` | Add **A-087**: **u1** in **lab-a** registered a device at **09:19 UTC**, seven minutes after signing in. This is the one result we expect to keep. |
| 7 | `"lab-b", "u2", "A-WRONG-TENANT", datetime(2026-01-01 09:20:00),` | Add a registration at **09:20 UTC** for **u2** in **lab-b**. The person label matches, but the organization is different, so it must be dropped. |
| 8 | `"lab-a", "u2", "A-OUTSIDE-WINDOW", datetime(2026-01-01 12:00:00),` | Add a registration at **12:00 UTC** for **u2** in **lab-a**. The person and organization match, but it is two hours and 47 minutes after sign-in, so it must be dropped. |
| 9 | `"lab-a", "u1", "A-BEFORE", datetime(2026-01-01 09:11:00)` | Add a registration at **09:11 UTC** for **u1** in **lab-a**. This happened one minute before sign-in, so it must be dropped. |
| 10 | `];` | Finish the registration list. |
| 11 | `S \| join kind=inner R on Tenant, UserId` | Pair records only when **both** the organization and person match. At this point the matching pairs can still have the wrong timing. |
| 12 | `\| where RTime between (STime .. (STime + 2h))` | Keep pairs where registration happened at the sign-in time or up to **two hours afterward**. Both endpoints of the window count. |
| 13 | `\| project Tenant, UserId, SignInId, AuditId` | Show only the four columns needed to check the result: organization, person, sign-in record number, and registration audit record number. The times were used in the check but are not displayed. |

## Check the expected result

The one row in [expected-results.csv](expected-results.csv) is:

| Organization | Person | Sign-in record | Registration record |
| --- | --- | --- | --- |
| lab-a | u1 | S-021 | A-087 |

The result is seven minutes apart in the same organization for the same person. If you get no rows or more than one row, compare the organization, person, and time rules. If your query editor adds a time filter, make sure it does not exclude the fictional January 1, 2026 events.

**What passing means:** The matching rules worked on these sample records. It does not show anyone was compromised, prove a sign-in caused a registration, or confirm production logs are complete. For a real hunt, check the original evidence and whether the enrollment was authorized before escalating.

Back to the [APT29 hunt](../README.md) or the [production KQL files](../queries/).

Reference: [Microsoft Learn: KQL join](https://learn.microsoft.com/en-us/kusto/query/join-operator).
