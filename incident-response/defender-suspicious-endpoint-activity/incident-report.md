# ID 5: Suspicious activity incident on one endpoint

[Incident Response](../README.md) · [Related Case 3 report](../defender-lab-alert-triage/incident-report.md) · [Repository home](../../README.md)

**Author:** James Banday | **Environment:** Authorized cybersecurity training | **Tool:** Microsoft Defender XDR

## Incident Response Summary

On December 29, 2026 HST, Microsoft Defender reported suspicious activity on one Windows training endpoint during preparation for an authorized Hack The Box Academy WinDbg lab. The case contained two high-severity alerts. The operator reported decommissioning the lab VM after an earlier, separate device isolation action. Case 5 was subsequently shown as **Closed**, classified **Benign Positive – Security Testing**, with both alerts resolved and zero active alerts.

**Outcome:** Recorded case disposition: Benign Positive – Security Testing. The affected guest was reported removed from use; the specific detection trigger and complete post-detection recovery remain unverified. The portal classification records the operator's disposition, not independent proof of root cause.

## Key findings

| Evidence | Verified finding |
|---|---|
| Severity | High |
| Affected assets | One training endpoint listed |
| Alerts | Two high-severity EDR alerts marked Detected during review |
| Detection names | Potential human-operated malicious activity; Compromised device (attack disruption) |
| Activity window | December 29, 4:44:46–4:50:50 PM HST |
| Case creation | December 29, approximately 5:28 PM HST |
| Response context | Earlier isolation verified on the same endpoint under a separate incident, not a confirmed second action for Case 5 |
| Final case status | Closed; Benign Positive – Security Testing; 0 active alerts |

## Incident response – Step by step

### Step 1 – Identification

Review the case title, alert severity, and first and last activity. The case contained two high-severity alerts on one endpoint.

### Step 2 – Analysis

Compare the alert time with the authorized training timeline. The operator reported WinDbg lab preparation and network troubleshooting during the detection period. A historical activity screenshot shows an outbound DNS request to the lab's local resolver. The record is consistent with the reported connectivity troubleshooting, but does not identify the initiating process or establish the trigger for the two EDR alerts. Successful malicious execution was not established.

### Step 3 – Scope

Check the affected asset and related alerts. The endpoint's identity matched the lab environment. A shared endpoint and similar titles do not prove that the separate incidents have the same cause.

### Step 4 – Containment

The earlier December 29 device isolation was confirmed completed in Defender Action Center. Isolation restricted network communication while retaining required security-management connectivity. No second isolation action was confirmed for Case 5.

### Step 5 – Eradication and recovery

The operator reported deleting the lab VM. This removes the guest from use as reported, but prevents further live validation. Preserve historical evidence and use a fresh, isolated VM for future training.

### Step 6 – Closure

The final case screenshots show Closed, Benign Positive – Security Testing, and zero active alerts. The recorded disposition is distinct from an independently verified determination. Case closure does not independently establish eradication or recovery.

### Step 7 – Lessons learned

Preserve alert visibility and review related cases independently until a common trigger is verified. A detection is not proof of attack execution, and resolving a case is not equivalent to verifying the endpoint's clean state.

## Why It Matters

This investigation demonstrates how to correlate an endpoint detection with authorized training activity, verify a containment action and document limitations. Separating confirmed evidence from operator-reported context helps analysts avoid premature conclusions and preserve an accurate incident history.

## References

- [Microsoft Defender XDR: Investigate alerts](https://learn.microsoft.com/en-us/defender-xdr/investigate-alerts)
- [Microsoft Defender XDR: Manage incident cases](https://learn.microsoft.com/defender-xdr/manage-incident-cases)
- [Microsoft Defender XDR: Automatic attack disruption](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)

**Evidence handling:** This public summary omits private tenant, account, endpoint and network identifiers. No raw incident report or private logs are included.
