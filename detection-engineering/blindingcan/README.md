# Detection engineering

[Back to walkthrough](../../malware/blindingcan/README.md) · [Reverse engineering](../../reverse-engineering/blindingcan/README.md)

**What is detection engineering?** Creating and validating checks that help identify suspicious activity or known files. For example, a security team can search endpoint records for a published malicious file fingerprint.

## Step 12 – Separate lab validation from campaign hunting

| Evidence | Meaning |
|---|---|
| Training file SHA-256 | `73F9FBE0F2CBBEDC5BAC0AEFDEE1394BE571CDEFCD2F44268C26BDB354EAC703` identifies this harmless compiled build only. |
| Report strings | Describe published BLINDINGCAN observations; not a malicious signature. |
| Published campaign indicators | Obtain independently from the Gen Threat Labs report and validate against authorized telemetry. |

### Verified lab fingerprint comparison

~~~powershell
Get-FileHash .\BlindingCan.exe -Algorithm SHA256
~~~
**Purpose:** Calculate the program's exact fingerprint without running it. The recorded pre- and post-analysis values matched.

[Initial verification](../../malware/blindingcan/screenshots/06_blindingcan_executable_hash_verification.png) · [Final verification](../../malware/blindingcan/screenshots/19_ida_pro_final_evidence_verification.png)

### Defensive follow-on hunt (not conducted)

In Defender Advanced Hunting, confirm authorized log coverage before searching exact published hashes. Example template:

~~~kusto
DeviceFileEvents
| where Timestamp > ago(30d)
| where SHA256 == "REPLACE_WITH_VERIFIED_PUBLISHED_CAMPAIGN_SHA256"
| project Timestamp, DeviceName, FileName, FolderPath, SHA256, ActionType
~~~

- Line 1 selects recorded file activity.
- Line 2 limits the investigation to the last 30 days.
- Line 3 compares a verified **campaign** hash, not the lab executable.
- Line 4 displays information for analyst review.

**Limitation:** A match is a lead, not proof of execution; missing hash fields or retained logs limit coverage. No KQL, SPL, YARA deployment, dynamic analysis or live network hunt was performed for this training exercise.

[Original threat research](https://www.gendigital.com/blog/insights/research/lazarus-blindingcan-attack-chain)
