# Detection engineering: WannaCry YARA and SPL

[Back to walkthrough](../../malware/wannacry/README.md) · [Download the tested YARA rule](rules/wannacry_combined_static_ioc.yar) · [Fine-tuned SPL queries and line-by-line explanations](spl/README.md)

**Objective:** Create and test a defensive detection that recognizes observed characteristics of the known sample.

**What is detection engineering?** Detection engineering is the process of creating and testing security rules that help analysts identify possible threats. For example, an analyst can create a rule that looks for several suspicious file indicators. Testing the rule helps determine whether it identifies the known threat without flagging unrelated files.

**What is YARA?** YARA is a security tool that searches files for specific text or other patterns. For example, an analyst can create a rule that looks for several filenames found in a known malware sample. YARA examines file contents without running the file.

**What is SPL?** SPL (Search Processing Language) is the language used by Splunk to search security records. For example, an analyst can search for recorded events mentioning a suspicious filename. YARA checks files; SPL searches collected logs.

## Step 9 – Build and validate the rule

### 1. Understand the detection rule

YARA identifies files with selected traits without running them. The rule is a candidate based on the four strings corroborated in Ghidra. Use the provided .yar file in your rules directory. The case SHA-256 in metadata documents provenance; the rule itself uses strings and PE/size checks, not an exact hash condition.

### YARA rule explained line by line

The line numbers correspond to the [tested rule file](rules/wannacry_combined_static_ioc.yar).

| Line | Rule statement | Plain-language explanation |
|---:|---|---|
| 1 | `rule WannaCry_Combined_Static_IOC` | Gives the detection rule its name. IOC means indicator of compromise. |
| 2 | `{` | Starts the rule. |
| 3 | `meta:` | Begins the information describing the rule. |
| 4 | `description` | Explains what the rule is intended to detect. |
| 5 | `author` | Identifies who developed the rule: James Banday. |
| 6 | `incident_id` | Links the rule to the investigation case. |
| 7 | `malware_family` | Identifies the malware family under investigation: WannaCry. |
| 8 | `sha256` | Records the verified sample's digital fingerprint for reference. It is not a matching condition. |
| 9 | `version` | Tracks the current rule version for future updates. |
| 10 | `scope` | Clarifies that the rule was tested in a defensive lab. |
| 12 | `strings:` | Introduces the readable text patterns to look for. |
| 13 | `$s1 = "mssecsvc.exe"` | Looks for a filename associated with WannaCry; this match is required. |
| 14 | `$s2 = "launcher.dll"` | Looks for the observed DLL filename reference. |
| 15 | `$s3 = "PlayGame"` | Looks for the observed function name. |
| 16 | `$s4 = "WINDOWS"` | Looks for a Windows-related reference; generic on its own. |
| 18 | `condition:` | Introduces the requirements that determine whether the file matches. |
| 19 | `uint16(0) == 0x5A4D and` | Checks that the file starts with the MZ signature commonly used by Windows executable files. |
| 20 | `filesize < 1200KB and` | Requires the file size to be below 1,200 KB. |
| 21 | `$s1 and` | Requires the WannaCry-associated filename to be present. |
| 22 | `2 of ($s*)` | Requires at least two of the four defined text patterns, including the mandatory $s1. |
| 23 | `}` | Ends the rule. |

Lines 11 and 17 are blank lines for readability.

#### What do the string modifiers mean?

| Modifier | Meaning |
|---|---|
| `fullword` | Matches the specified text with word boundaries, not as part of a longer alphanumeric word. |
| `ascii` | Searches for the text in standard single-byte form. |
| `wide` | Also searches for the text in the two-byte Windows-style representation supported by YARA. |
| `nocase` | Ignores uppercase and lowercase differences where specified. |

**How the rule works:** A file matches only if it begins with MZ, is smaller than 1,200 KB, contains `mssecsvc.exe`, and contains at least one additional listed string. The rule does not require all four strings and does not use the metadata hash as a matching condition.

**Why it matters:** Combining several observed traits can help distinguish the known sample from unrelated files; it is not proof of infection or a replacement for investigation.

### 2. Prepare the rule

~~~bash
mkdir -p rules
~~~
**Purpose:** Prepare a detection directory. Save the provided YARA rule as rules/wannacry_combined_static_ioc.yar.

![Figure 35: Created the combined four-string static YARA rule.](../../malware/wannacry/screenshots/35_yara_combined_static_ioc_rule.png)

*Figure 35: Created the combined four-string static YARA rule.*

### 3. Test the known sample and a harmless control

**What is a positive or negative control?** A control is a sample with a known expected result used to test a detection. For example, the verified WannaCry-associated file was expected to match the YARA rule (positive control), while a harmless training file was expected not to match (negative control). Both help demonstrate whether the rule behaves as expected in the tested cases.

~~~bash
yara -s rules/wannacry_combined_static_ioc.yar evidence/sghvvx2mz.exe
~~~
**Purpose:** Static scan of the already-preserved file. Actual result: rule matched and all four strings were reported.

~~~bash
yara rules/wannacry_combined_static_ioc.yar ~/Ghidra-Training/Go-PE/ghidra_training.exe
~~~
**Purpose:** Test a harmless Windows Go executable. Actual result: no match.

| Test | Expected | Observed |
|---|---|---|
| Verified sample | Match | Match; four strings. |
| Benign training PE | No match | No match. |

![Figure 36: Known sample matched all four strings; benign PE did not match.](../../malware/wannacry/screenshots/36_yara_positive_and_negative_validation.png)

*Figure 36: Known sample matched all four strings; benign PE did not match.*

**Finding:** One rule matched all four observed strings on the verified sample and returned no match on the harmless control.

**Why it matters:** Both tests behaved as expected. This demonstrates the rule's usefulness for the specific tested files, not its accuracy across every WannaCry variant or all legitimate programs. Further authorized detection testing is needed before production use.

## Fine-tuned Splunk SPL queries

[Five interview-ready SPL searches](spl/README.md) cover log coverage, exact SHA-256, process context, file creation and Defender alerts/actions. Each query includes a short explanation of every line. These are follow-on templates; the Windows investigation used PowerShell, not a verified SPL run.

## Summary of Findings

| Check | Result |
|---|---|
| Rule | 1 combined static YARA rule |
| Known sample | Match; all 4 strings reported |
| Harmless control | No match |
| Splunk searches | 5 templates, not executed in this lab |

**Conclusion:** The lab demonstrated a defensive file-detection rule with scoped positive and negative validation. It did not establish malware execution or production detection performance.

[Next: Digital forensics](../../digital-forensics/wannacry/README.md)
