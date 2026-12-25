# Mitigations

**What are mitigations?** Mitigations are protective measures that reduce the likelihood or impact of a security incident. For example, an organization can review unnecessary access permissions or apply security updates. The effectiveness of a change needs to be verified.

1. Confirm whether commercial Ivanti ITSM held organization credentials. Follow the [Ivanti advisory](https://hub.ivanti.com/s/article/Ivanti-IT-Service-Management-Security-Incident?language=en_US) and [Microsoft recommendations](https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/).
2. If exposed, coordinate approved rotation of shared application secrets, certificates and other credentials; remove old credentials after validating replacements.
3. Review enterprise apps, owners, permissions and role assignments; remove unnecessary access with approval.
4. Verify application sign-in IP fields, Graph logs, Entra audit, Azure Activity and resource-specific logs; retain relevant records.
5. Monitor unexpected app sign-ins, new credentials and unusual mailbox or cloud access.
6. Reconnect vendor integrations only with owner/vendor approval; verify service functionality.
7. Isolate or reimage endpoints only when endpoint evidence supports compromise, after evidence preservation and approval.

No production changes were made during this training hunt. The commercial incident is not evidence of impact to a separately hosted FedRAMP environment.
