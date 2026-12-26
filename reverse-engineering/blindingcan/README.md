# Reverse engineering with IDA Pro

[Back to walkthrough](../../malware/blindingcan/README.md) · [Source code](../../malware/blindingcan/source/blindingcan_report_analysis_v3_1.c)

**What is reverse engineering?** Examining compiled instructions to understand what a program does. For example, IDA can display reconstructed C-like instructions even when original function names are missing. We used the known benign source to verify our interpretation.

## Step 5 – Import the file into IDA

1. Open a licensed IDA installation offline and choose **New**.
2. Select the verified local `BlindingCan.exe`, not a malware sample.
3. Accept **Portable executable for AMD64 (PE)**, **MetaPC** and automatic analysis.
4. Select **No** at the PDB prompt for the initial independent analysis.

**What is a PE?** Portable Executable is the Windows file format for programs and supporting libraries. For example, a Windows .exe uses PE to organize instructions and data.

**What is a PDB?** A Program Database contains debugging information, including function names and variable types. Declining it lets the analyst practice finding functions without those names.

![Figure 07: IDA PE loader for AMD64; MetaPC and autoanalysis selected.](../../malware/blindingcan/screenshots/07_ida_pro_pe_import_settings.png)

*Figure 07: IDA PE loader for AMD64; MetaPC and autoanalysis selected.*

![Figure 08: PDB prompt; debug symbols declined for initial analysis.](../../malware/blindingcan/screenshots/08_ida_pro_pdb_prompt.png)

*Figure 08: PDB prompt; debug symbols declined for initial analysis.*

![Figure 09: PE metadata: x64 format, compiler guess and file fingerprint; license details redacted.](../../malware/blindingcan/screenshots/09_ida_pro_initial_disassembly.png)

*Figure 09: PE metadata: x64 format, compiler guess and file fingerprint; license details redacted.*

**Finding:** IDA recognized the 64-bit Windows format. The recorded metadata showed the locally compiled fingerprint.

## Step 6 – Identify the main function

**What are strings?** Text stored inside a compiled program, such as a title or message. A string can help identify the part of the code that uses it.

1. Open **Strings** (Shift+F12). Search for `BLINDINGCAN Published-Research Analysis v3.1`.
2. Double-click the string and follow the data cross-reference (press X or double-click the shown reference).
3. Press **F5** in the referenced function to view its pseudocode, if a local decompiler is available.

![Figure 10: Report title located in the data section with a cross-reference.](../../malware/blindingcan/screenshots/10_ida_pro_report_string_identification.png)

*Figure 10: Report title located in the data section with a cross-reference.*

![Figure 11: Main function pseudocode: embedded research rows and three-case report loop.](../../malware/blindingcan/screenshots/11_ida_pro_main_function_decompilation.png)

*Figure 11: Main function pseudocode: embedded research rows and three-case report loop.*

**Finding:** Function `sub_140012400` corresponds to `main()`. The code stores research case labels, prints the report header and loops over three cases. The displayed case descriptions are data, not observed malware behavior.

## Step 7 – Analyze the investigation function

Double-click `sub_14001114F` in the main report loop, then follow `sub_140011C50`.

**What is a thunk?** A small forwarding function. For example, it passes inputs to the actual function rather than doing the investigation itself.

![Figure 12: Investigation forwarding function (thunk).](../../malware/blindingcan/screenshots/12_ida_pro_investigation_function_thunk.png)

*Figure 12: Investigation forwarding function (thunk).*

![Figure 13: Underlying investigation function: filter, validate and record findings.](../../malware/blindingcan/screenshots/13_ida_pro_investigation_function_analysis.png)

*Figure 13: Underlying investigation function: filter, validate and record findings.*

| Pseudocode lines | Explanation |
|---|---|
| 19–20 | Initializes an empty report and checks input. |
| 22–25 | Loops over records matching the selected case. |
| 27–30 | Validates, displays and records the findings. |
| 32–34 | Counts invalid records. |
| 46 | Returns the completed report. |

**Finding:** The underlying function matches `investigate_case()` in the source. Right-click the function name → **Rename global item** (N) → enter `investigate_case`.

## Step 8 – Identify the record-finding function

![Figure 14: Renamed investigation function in IDA; original executable left unchanged.](../../malware/blindingcan/screenshots/14_ida_pro_investigation_function_renamed.png)

*Figure 14: Renamed investigation function in IDA; original executable left unchanged.*

Follow the function called on line 30, `sub_14001100A`, then the thunk's target `sub_1400120A0`.

![Figure 15: Record-finding function counts observations, gaps and categories.](../../malware/blindingcan/screenshots/15_ida_pro_record_finding_analysis.png)

*Figure 15: Record-finding function counts observations, gaps and categories.*

| Pseudocode lines | Explanation |
|---|---|
| 6 | Counts the reviewed record. |
| 7–10 | Counts an explicit gap when evidence is not established. |
| 12–16 | Counts a reported observation and marks its category. |

Rename the underlying function `record_finding`. Renaming updates the analysis database, not the original EXE.

## Step 9 – Review report generation and decision logic

Return to the main function (IDA View-A → G → `140012400` → F5). Follow `sub_14001121C` to `sub_140011F20`.

![Figure 16: Report-generation function prints research summary and CAT 0 label.](../../malware/blindingcan/screenshots/16_ida_pro_report_generation_analysis.png)

*Figure 16: Report-generation function prints research summary and CAT 0 label.*

**Finding:** The function prints totals, reported scope and next action. It explicitly prints local finding not assessed and CAT 0 training. Rename it `print_report`.

Follow the function on line 9, `sub_1400110FA`, to `sub_140011A30`.

![Figure 17: Decision function separates reported backdoor, related loader and inconclusive outcomes.](../../malware/blindingcan/screenshots/17_ida_pro_decision_logic_analysis.png)

*Figure 17: Decision function separates reported backdoor, related loader and inconclusive outcomes.*

**Finding:** The function returns an inconclusive result if no observation is available (lines 4–5), a reported backdoor result if the appropriate category is marked (6–7), a related-loader result for the other category (8–9), and inconclusive otherwise (10). Rename it `determine_outcome`.

## Step 10 – Review imported libraries

**What are imports?** Functions a program references in other libraries. For example, an application can use a Windows library to print text or access common system services. The presence of a function does not prove a particular activity occurred.

Select **Imports**.

![Figure 18: Debug runtime and Windows imports; imports do not establish malicious behavior.](../../malware/blindingcan/screenshots/18_ida_pro_imported_functions.png)

*Figure 18: Debug runtime and Windows imports; imports do not establish malicious behavior.*

| Library | Meaning |
|---|---|
| VCRUNTIME140D | Visual C++ debug runtime support |
| ucrtbased | Standard C text and runtime functions |
| KERNEL32 | Common Windows services |

**Limitation:** Imports such as IsDebuggerPresent can come from ordinary runtime support; the import alone does not establish anti-analysis activity.

## Step 11 – Preserve and verify evidence

Save the IDA analysis database (Ctrl+S). In PowerShell repeat the checksum of the original file:

~~~powershell
Get-FileHash 'C:\DFIR-Training\BLINDINGCAN-IDA\BlindingCan\x64\Debug\BlindingCan.exe' -Algorithm SHA256
~~~
**Purpose:** Verify the binary remains unchanged after the static analysis.

![Figure 19: Final SHA-256 matched the pre-analysis baseline.](../../malware/blindingcan/screenshots/19_ida_pro_final_evidence_verification.png)

*Figure 19: Final SHA-256 matched the pre-analysis baseline.*

**Result:** The SHA-256 matched the recorded baseline: `73F9FBE0F2CBBEDC5BAC0AEFDEE1394BE571CDEFCD2F44268C26BDB354EAC703`.

**Why it matters:** Five key functions were identified by examining the compiled program and comparing the pseudocode to the benign source. No live malware was executed. Addresses are specific to this build; other builds may differ.

[Next: Detection engineering](../../detection-engineering/blindingcan/README.md) · [IDA documentation](https://docs.hex-rays.com/getting-started/basic-usage)
