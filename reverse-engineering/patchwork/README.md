# Reverse engineering: Ghidra
[Back to walkthrough](../../threat-hunt/patchwork/README.md)

**Objective:** Examine the available structure of the verified PE without launching it.

**What is reverse engineering?** Reverse engineering means studying a compiled program to understand its structure and clues about its behavior. For example, an analyst may inspect readable text and available functions to identify suspicious filenames. Ghidra converts compiled instructions into a view that is easier to examine; it does not prove that any function actually ran.

## Step 4 – Import and analyze

1. Open Ghidra in the offline Kali VM. Create a non-shared project named QuasarRAT_Static_Analysis.
2. Open **File → Import File**, select the already-preserved `evidence/sample.bin` and retain the detected Windows x86 PE format.
3. Verify the imported source fingerprint against the static evidence. Read the import summary; note missing local library lookup warnings.
![Figure 13: Ghidra import summary: x86 PE, metadata, matching hash and library warnings.](../../threat-hunt/patchwork/screenshots/13_ghidra_sample_import.png)

*Figure 13: Ghidra import summary: x86 PE, metadata, matching hash and library warnings.*

4. Review the automatically analyzed program's entry-point view. Do not use a debugger or run the sample. Ghidra identified a 32-bit Windows executable; the displayed metadata included BraveBrowserSetup-BRV010.exe, FiveM External and version 1.86.142.0.
![Figure 14: Entry point shown in Ghidra's decompiler (static view).](../../threat-hunt/patchwork/screenshots/14_ghidra_entry_point.png)

*Figure 14: Entry point shown in Ghidra's decompiler (static view).*


## Step 5 – Examine static evidence

1. Open **Window → Memory Map**. Review headers and six mapped sections; the resource section is large relative to the code section. This is a structural observation, not proof of concealed payload behavior.
![Figure 15: Memory map: headers and six sections.](../../threat-hunt/patchwork/screenshots/15_ghidra_memory_map.png)

*Figure 15: Memory map: headers and six sections.*

2. Open **Symbol Tree → Imports**. Four Windows libraries were referenced: ADVAPI32, KERNEL32, SHELL32 and USER32. Imported functions indicate possible functionality, not execution.
![Figure 16: Imported Windows libraries and functions.](../../threat-hunt/patchwork/screenshots/16_ghidra_imported_libraries.png)

*Figure 16: Imported Windows libraries and functions.*

3. Open **Window → Defined Strings**. Filter on BraveBrowserSetup. Ghidra displayed 83 defined strings, with two visible installer-name matches.
![Figure 17: 83 defined strings, filtered to two installer references.](../../threat-hunt/patchwork/screenshots/17_ghidra_defined_strings.png)

*Figure 17: 83 defined strings, filtered to two installer references.*

4. Open **Window → Functions**. Six entries were visible, including the entry point; five were automatically named.
![Figure 18: Six identified function entries.](../../threat-hunt/patchwork/screenshots/18_ghidra_function_inventory.png)

*Figure 18: Six identified function entries.*

5. Verify the original static evidence remains unchanged.
~~~bash
sha256sum -c evidence/analysis.sha256
~~~
**Purpose:** Verify the archive, working copy and three text evidence files.

![Figure 19: Five static evidence files still verified after Ghidra review.](../../threat-hunt/patchwork/screenshots/19_post_reverse_engineering_integrity.png)

*Figure 19: Five static evidence files still verified after Ghidra review.*

**Finding:** 83 defined strings, six function entries, four imported libraries, and matching evidence fingerprints. Metadata names are inconsistent, which warrants investigation, not proof of disguising behavior.

[Next: Detection engineering](../../detection-engineering/patchwork/README.md)
