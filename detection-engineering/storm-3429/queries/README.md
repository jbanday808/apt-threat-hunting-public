# KQL query library

Each file contains a read-only search and a short explanation for every line below the code. Paste the full query in Defender Advanced Hunting or the appropriate connected Sentinel workspace. Adjust the time range, select Set in query and use a fixed end time for repeatability. Optional searches were not run in the completed hunt because the necessary data was unavailable. 

| Query | Purpose | Status |
|---|---|---|
| [Q01](Q01.kql) | Sentinel application sign-in coverage | Executed |
| [Q01A](Q01A.kql) | Defender application sign-in coverage | Executed |
| [Q02](Q02.kql) | Entra audit coverage | Executed |
| [Q03](Q03.kql) | Sentinel Graph coverage | Executed |
| [Q03A](Q03A.kql) | Defender Graph coverage | Executed |
| [Q04](Q04.kql) | Find Ivanti-named applications | Executed |
| [Q05](Q05.kql) | Application sign-in IOC comparison | Executed; IP coverage missing |
| [Q05A](Q05A.kql) | Graph IOC comparison | Executed; corrected query |
| [Q06](Q06.kql) | Review application sign-in results | Executed |
| [Q06A](Q06A.kql) | Application IP coverage | Executed |
| [Q06B](Q06B.kql) | Graph IP coverage | Executed |
| [Q07](Q07.kql) | Repeated app failures by IP | Optional; not run |
| [Q08](Q08.kql) | Audit keyword search | Executed |
| [Q08A](Q08A.kql) | Broaden audit operation review | Executed |
| [Q08B](Q08B.kql) | Application-related audit changes | Executed |
| [Q08C](Q08C.kql) | Identify audit actors and targets | Executed |
| [Q08D](Q08D.kql) | Examine changed properties | Executed |
| [Q09](Q09.kql) | Directory discovery requests | Executed |
| [Q09A](Q09A.kql) | Directory requests without delegated scope | Executed |
| [Q09B](Q09B.kql) | Resolve selected Microsoft application sign-in | Executed |
| [Q09C](Q09C.kql) | Review selected Microsoft app Graph activity | Executed |
| [Q10](Q10.kql) | Mailbox-related requests | Executed |
| [Q10A](Q10A.kql) | Mailbox delegated scope review | Executed |
| [Q11](Q11.kql) | Verify token coverage | Executed |
| [Q11A](Q11A.kql) | Compare successful sign-in tokens with Graph | Executed |
| [Q12](Q12.kql) | Azure Activity coverage | Executed |
| [Q13](Q13.kql) | Sensitive Azure operations | Optional; not run |
| [Q14](Q14.kql) | Key Vault audit coverage | Executed |
| [Q14A](Q14A.kql) | Legacy Key Vault coverage | Executed |
| [Q15](Q15.kql) | Key Vault secret/key/certificate operations | Optional; not run |

**What is KQL?** KQL (Kusto Query Language) is used to search and summarize data in Microsoft security tools. For example, an analyst can filter sign-in records to a particular time period and count them. A query only finds information present in the records being searched.

**What is log coverage?** Log coverage describes which activity was recorded, for which systems and during which time period. For example, if a computer's DNS logs start in December, those records cannot establish what happened in October. Confirm coverage before interpreting empty results.

## Indicators

26 unique IPs from the Microsoft and Ivanti reports, after deduplication. Excluded corrected false positives 20.190.144.170 and 40.126.35.153. Exact matches are investigative leads, not proof of compromise. Do not browse indicator IPs.

## KQL basics

- Table: selects the record source.
- `where`: filters rows.
- `summarize`: counts or groups rows.
- `project`: selects displayed fields.
- `order by`: sorts results.
- `let`: defines a value or temporary list.

[Walkthrough](../../../threat-hunt/storm-3429/README.md) · [Defender application sign-in schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-entraidspnsigninevents-table) · [Graph schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-graphapiauditevents-table)
