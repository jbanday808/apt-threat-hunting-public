# Attack chain and decision diagrams

**How to read the diagrams:** The reported attack chain describes events in public threat intelligence, while the hypothesis diagram describes the analyst's decision process. For example, missing application sign-in IPs result in an inconclusive check rather than proof that no attack occurred.

## Attack chain (campaign-reported, not observed locally)

![Attack chain](attack-chain.png)

1. Credentials shared with Ivanti ITSM were exposed.
2. The actor signed in using trusted application identities.
3. The actor identified cloud users, groups, applications, devices and permissions.
4. Additional app credentials were added to preserve access.
5. Where permissions allowed, cloud keys or credentials were retrieved or targeted.
6. Selected email messages were collected.

## Campaign timeline (UTC)

| Date | Reported event |
|---|---|
| Dec 17, 2026 | Ivanti identified suspicious activity. |
| Dec 18 | Microsoft observed the earliest successful application sign-in at 08:13. |
| Dec 18–21 | Additional application credentials were created in affected tenants. |
| Dec 19–20 | Broader sign-in wave; concentrated burst early Dec 20. |
| Dec 20 | Additional environments were implicated. |
| Dec 21 | Ivanti published its advisory and suspended ITSM cloud environments. |
| Dec 22 | Microsoft published its investigation. |
| Dec 23 | Ivanti corrected its indicator list. |

[Microsoft report](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/) · [Ivanti advisory](https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US)

## Hypothesis decision

![Decision diagram](hypothesis.png)

True means verified unauthorized activity; false requires sufficient coverage and a scoped negative result; inconclusive means evidence gaps remain. **Actual hunt: inconclusive.**
