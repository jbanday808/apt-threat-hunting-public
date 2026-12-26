# Detection engineering: QuasarRAT YARA and Microsoft Defender KQL

[Back to walkthrough](../../threat-hunt/patchwork/README.md) · [YARA rule](rules/quasarrat_combined_static_ioc.yar) · [Fine-tuned KQL queries](kql/README.md) · [Proactive threat hunt](../../threat-hunt/patchwork/threat-hunt/README.md)

**What is detection engineering?** Creating and testing rules that identify suspicious activity. For example, an analyst can test whether a rule recognizes an identified malicious file while leaving a harmless file unmatched.

**What is YARA?** A tool that compares file contents with specified patterns without running the file. In this case, two observed text references and the exact fingerprint identify the particular sample.

## Step 6 – Validate the YARA rule

~~~bash
mkdir -p rules
~~~
**Purpose:** Prepare the rules folder.

Save the [commented rule](rules/quasarrat_combined_static_ioc.yar) in the rules directory.
![Figure 20: Created the combined exact-sample YARA rule.](../../threat-hunt/patchwork/screenshots/20_quasarrat_combined_static_yara_rule.png)

*Figure 20: Created the combined exact-sample YARA rule.*

| Rule section | Meaning |
|---|---|
| import hash | Enables digital fingerprint checks. |
| meta | Describes the author, case, sample and scope. |
| strings | Searches for two observed installer-name references. |
| condition | Requires MZ header, exact size, both strings and exact SHA-256. |

~~~bash
yara -s rules/quasarrat_combined_static_ioc.yar evidence/sample.bin
~~~
**Purpose:** Check the preserved known sample without executing it.

~~~bash
yara rules/quasarrat_combined_static_ioc.yar /usr/bin/ls
~~~
**Purpose:** Run a harmless Linux negative control.

![Figure 21: Sample matched two strings; the missing Go control could not be opened; Linux control did not match.](../../threat-hunt/patchwork/screenshots/21_quasarrat_yara_validation.png)

*Figure 21: Sample matched two strings; the missing Go control could not be opened; Linux control did not match.*

| Test | Result |
|---|---|
| Known sample | Match; both strings reported. |
| Planned Go Windows PE | Not tested; file could not be opened. |
| Linux ls | No match. Not a Windows PE specificity test. |
~~~bash
sha256sum -c evidence/yara.sha256
~~~
**Purpose:** Verify the original local rule manifest.

![Figure 22: YARA rule checksum verified.](../../threat-hunt/patchwork/screenshots/22_quasarrat_yara_rule_integrity.png)

*Figure 22: YARA rule checksum verified.*

The original local rule checksum was `e92269e5cfa98d27411a21942aab081b41a406690a80bec6b61db2ef0b3e9a6f`. The published rule reconstructs the tested logic with comments; its serialization may differ. It is **an exact-sample detection**, not a family-wide rule.

## KQL threat hunting
[Eight executed KQL searches and short line-by-line explanations](kql/README.md). Seven indicator searches returned zero results in available cloud telemetry.

[Next: Windows evidence](../../dynamic-analysis/patchwork/README.md)
