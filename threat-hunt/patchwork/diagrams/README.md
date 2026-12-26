# Diagrams: Patchwork / QuasarRAT
[Back to walkthrough](../README.md)

## Diagram 01 – Observed local event sequence

![Observed event flow](patchwork-observed-flow.svg)

Defender's earlier quarantine preceded the recorded launch. The later reported persistence artifacts and removal do not establish task execution or a remote connection.

## Diagram 02 – Defensive investigation workflow

![Defensive workflow](patchwork-defensive-workflow.svg)

| Stage | What the analyst did | Key tools | Detailed walkthrough |
|---|---|---|---|
| 1. Verify file | Matched file fingerprint | 7-Zip, SHA-256, File | [Static](../../../static-analysis/patchwork/README.md) |
| 2. Review structure | Read text and function inventory | Ghidra, Strings | [Reverse engineering](../../../reverse-engineering/patchwork/README.md) |
| 3. Monitor evidence | Reviewed local process activity | Noriben, Sysmon, Defender | [Dynamic](../../../dynamic-analysis/patchwork/README.md) |
| 4. Preserve and recover | Verified evidence and reviewed recovery checks | PowerShell | [Forensics](../../../digital-forensics/patchwork/README.md) |
| 5. Validate detection | Matched exact sample and reviewed cloud records | YARA, Defender KQL | [Detection](../../../detection-engineering/patchwork/README.md) |
| 6. Report | Documented findings and gaps | MITRE, response guide | [Report](../../../incident-response/patchwork/incident-report.md) |
