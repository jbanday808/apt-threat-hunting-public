# Troubleshooting, errors and fixes
[Back to walkthrough](../../../threat-hunt/patchwork/README.md)

**Objective:** Explain observed problems and safe next actions without changing the original evidence.

| Issue | Meaning | Safe resolution and link |
|---|---|---|
| Network isolation | VM must be disconnected. | [Verify interface and routes](../../../static-analysis/patchwork/README.md#step-2--prepare-the-lab). |
| Ghidra missing local libraries | Local library lookup incomplete. | [Document import warnings](../../../reverse-engineering/patchwork/README.md#step-4--import-and-analyze); do not download or repair sample. |
| Windows initialization error 0x8007000B | UI error does not prove no execution. | [Review existing process records](../../../dynamic-analysis/patchwork/README.md#step-7--review-windows-monitoring); do not retry. |
| YARA control file could not open | Expected Go file unavailable. | [Use a verified harmless control](../../../detection-engineering/patchwork/README.md#step-6--validate-the-yara-rule). Linux check is not PE-specific validation. |
| Empty cloud KQL results | Records predate lab. | [Verify coverage first](../../../detection-engineering/patchwork/kql/README.md#1-verify-logging-coverage); do not infer absence. |
| TaskScheduler.evtx missing after restore | Export not retained at that path. | [Preserved evidence only](../../../digital-forensics/patchwork/README.md); do not restore suspect snapshot. |
| Full scan timestamps but no completion event | Timestamp alone is unreliable. | [Match Event 1001 to scan ID](../../../dynamic-analysis/patchwork/README.md#recovery-and-validation). |

**Why it matters:** Recording limitations makes the results reproducible and trustworthy.

[All troubleshooting guides](../../README.md)
