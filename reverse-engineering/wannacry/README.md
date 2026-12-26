# Reverse Engineering with Ghidra

[Back to walkthrough](../../malware/wannacry/README.md) · [Static analysis](../../static-analysis/wannacry/README.md)

**Objective:** Examine the internal structure of a WannaCry-associated file to identify potential malware indicators without running or modifying the file.

**What is reverse engineering?** Reverse engineering is the process of examining an existing program to understand how it was built and what it may be designed to do, without needing its original source code. For example, an analyst can examine a suspicious file to identify recognizable text and program components. This helps develop defensive detections without assuming the program has run.

**How it was used in this investigation:** Ghidra was used to examine the WannaCry-associated DLL's structure and readable text without running it. The findings helped identify four static indicators used to create the YARA detection rule. No ransomware execution was confirmed.

**What is Ghidra?** Ghidra is a tool that helps analysts inspect the internal structure of computer programs. For example, an analyst can use Ghidra to identify readable text and program components inside a suspicious file without starting it. The results can help identify potential malware indicators.

## Step 4 – Import and analyze

### What is a Portable Executable (PE)?

A Portable Executable (PE) is a standard file format Windows uses to organize program instructions and information. For example, an EXE application, a DLL supporting file and many Windows drivers use the PE format. The structure tells Windows what kind of file it is and how its contents are organized.

| File type | Plain-language meaning |
|---|---|
| EXE | A program designed to start as an application. |
| DLL | A library containing code or resources that other programs can use. |
| PE32+ | A PE file format used for 64-bit programs and libraries. |

**Finding:** Ghidra identified the sample, `sghvvx2mz.exe`, as a **64-bit Windows DLL (PE32+)**, not a standard standalone application. A filename ending in .exe does not change the file's actual format. This distinction helps explain why the reported direct Windows launch was unsuccessful; the exact cause of the Windows error was not independently established.

### Create the Ghidra project

1. Launch Ghidra in the isolated Kali environment:

~~~bash
ghidra
~~~

2. Select File → New Project → Non-Shared Project. Use the ghidra-project folder and name it WannaCry_Static_Analysis.

![Figure 13: Created the Ghidra static analysis project.](../../malware/wannacry/screenshots/13_ghidra_project_creation.png)

*Figure 13: Created the Ghidra static analysis project.*

3. Import the verified read-only evidence file, or use a harmless PE practice file. Confirm the file format, architecture and SHA-256 fingerprint.
4. Open the file in CodeBrowser for static analysis only. Record any warnings. Do not run, debug, repair or modify the malware.

### Import results

| Observation | What it means |
|---|---|
| Ghidra 12.2; 64-bit x86 | Ghidra recognized the file's processor architecture. |
| 161 function entries; seven initial memory blocks | Ghidra initially recognized program routines and regions of the file. |
| Resource and relocation warnings | Some data described in the file headers could not be located within the actual file. |
| KERNEL32.DLL not found locally | Ghidra did not have a local copy of a referenced Windows system library. |

**Finding:** The import succeeded, but some parts could not be fully interpreted. The resource section's stated raw size exceeded the file length, the relocation section began beyond the end of the file, and a relocation index was invalid. These warnings limit the analysis; they do not establish how the malware would behave. Preserve the sample as received.

![Figure 14: Portable Executable import succeeded; resource, relocation and missing-library warnings noted.](../../malware/wannacry/screenshots/14_ghidra_sample_import.png)

*Figure 14: Portable Executable import succeeded; resource, relocation and missing-library warnings noted.*

![Figure 15: Ghidra CodeBrowser shows PE sections and Symbol Tree.](../../malware/wannacry/screenshots/15_ghidra_codebrowser_interface.png)

*Figure 15: Ghidra CodeBrowser shows PE sections and Symbol Tree.*

## Step 5 – Examine the static evidence

### 1. Memory Map

**What is a memory map?** A memory map shows how a program's instructions and information are organized. For example, one area may contain instructions while another contains text or images. An analyst can use the map to examine the file's layout without running it.

In Ghidra, select Window → Memory Map to review the mapped regions.

| Region | What it contains |
|---|---|
| Headers | Basic information about the file and its layout. |
| .text | Program instructions. |
| .rdata | Information intended to be read without changes. |
| .data | Information intended to be read or changed. |
| .pdata | Information related to functions and error handling. |
| .rsrc | Embedded content, such as icons or other resources. |
| .reloc | Information Windows uses when adjusting where a program is placed in memory. |
| tdb | A block created by Ghidra, not an original section of the file. |

**Finding:** The resource region was mapped at approximately **5 MiB**, although the entire sample was only **75,776 bytes (74 KiB)** on disk.

**Why it matters:** The map describes the file's declared memory layout, not how much content was actually available. A large mapped region does not mean that much data was present or that the program ran.

![Figure 16: Mapped section permissions, unusually large resource span and artificial tdb block.](../../malware/wannacry/screenshots/16_ghidra_memory_map.png)

*Figure 16: Mapped section permissions, unusually large resource span and artificial tdb block.*

### 2. Imported Windows functions

**What are imports?** Imports are references to tasks a program may request from Windows or another piece of software. For example, an application may use a Windows function to open a document. A listed import shows a possible capability, not proof that the task occurred.

The captured Symbol Tree displayed references to common Windows functions:

| Function | Plain-language purpose |
|---|---|
| CreateFileA / CreateFileW | Opens or creates a file or other supported resource. |
| CreateProcessA | Starts a process. |
| CloseHandle | Releases a reference to a system resource. |
| ExitProcess | Ends a process. |

**Finding:** The sample referenced functions associated with files and running programs.

**Why it matters:** The references help identify possible capabilities and guide defensive monitoring. Legitimate applications use the same functions, so their presence alone does not prove that ransomware ran, opened files or encrypted data.

![Figure 17: Observed common Windows API references; these do not prove execution.](../../malware/wannacry/screenshots/17_ghidra_kernel32_imports.png)

*Figure 17: Observed common Windows API references; these do not prove execution.*

### 3. Defined Strings

**What are strings?** Strings are readable pieces of text stored inside a program. For example, an analyst might find a filename, label or message. These can provide clues about the file's identity without proving what it did.

The Defined Strings window displayed **173 strings**. The earlier command-line analysis extracted **241 string lines** using a different method; the two counts measure different extraction results and should not be added together.

| Observed text | Why it matters |
|---|---|
| `mssecsvc.exe` | A filename associated with WannaCry; useful as a defensive indicator. |
| `launcher.dll` | A DLL filename reference; its actual use was not established. |
| `PlayGame` | A name also listed as an exported function. |
| `WINDOWS` | A general Windows-related reference; not suspicious by itself. |

**Finding:** The four strings were incorporated into the [YARA detection rule](../../detection-engineering/wannacry/rules/wannacry_combined_static_ioc.yar). The rule matched all four on the analyzed sample and returned no match on one benign training file.

**Why it matters:** Combining multiple indicators helps identify the known sample. A single generic string or a YARA match does not prove infection.

![Figure 18: Ghidra identified 173 defined strings, including launcher.dll and PlayGame.](../../malware/wannacry/screenshots/18_ghidra_defined_strings.png)

*Figure 18: Ghidra identified 173 defined strings, including launcher.dll and PlayGame.*

![Figure 19: Observed the WannaCry-associated mssecsvc.exe filename.](../../malware/wannacry/screenshots/19_ghidra_wannacry_filename_indicator.png)

*Figure 19: Observed the WannaCry-associated mssecsvc.exe filename.*

### 4. Exports and function inventory

**What are exports?** Exports are named tasks that a program or supporting file makes available to other software. For example, a supporting file may offer a function that another application can use to display information. An export name alone does not prove that the task was performed.

**Finding:** Ghidra displayed an entry label and an export named `PlayGame` (ordinal 1). This name alone does not establish what the function does or whether it was called.

![Figure 20: Export list shows entry and PlayGame; code pane redacted.](../../malware/wannacry/screenshots/20_ghidra_exported_functions.png)

*Figure 20: Export list shows entry and PlayGame; code pane redacted.*

After automatic static analysis, the function inventory increased from **161 to 195 entries**.

**Why it matters:** Ghidra recognized more possible program routines as it examined the file. The count does not represent 195 malicious activities or functions that were actually executed.

![Figure 21: Ghidra displayed 195 function entries.](../../malware/wannacry/screenshots/21_ghidra_function_inventory.png)

*Figure 21: Ghidra displayed 195 function entries.*

### 5. Decompiler

**What is a decompiler?** A decompiler is a tool that translates computer instructions into a form that is easier for an analyst to read. For example, it can help show where a program refers to a particular filename. The result is an approximation, not the original source code or proof of activity.

**Finding:** The documented decompiler view corroborated a Windows-related filename reference. The code body is redacted in the public screenshot.

**Why it matters:** The view supports the static indicator assessment, but does not demonstrate ransomware execution, encryption or propagation.

![Figure 22: Decompiler view of PlayGame documented; code body redacted.](../../malware/wannacry/screenshots/22_ghidra_playgame_decompiler.png)

*Figure 22: Decompiler view of PlayGame documented; code body redacted.*

### 6. Evidence Integrity Verification

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file, displayed as 64 hexadecimal characters. For example, an analyst can compare the fingerprint before and after examining a file to check whether it changed. Matching fingerprints provide strong evidence that the file's contents remained unchanged.

**Why is SHA-256 important in malware analysis?**

- Identifies a specific known malware sample by its fingerprint.
- Verifies that preserved evidence has not been modified.
- Allows comparison against known file hashes in threat intelligence databases such as VirusTotal.

**Example:** If the SHA-256 fingerprints of the WannaCry sample match before and after analysis, the sample's contents are unchanged to a very high degree of confidence. A matching hash alone does not establish that malware executed.

**Finding:** All **four static evidence files** passed integrity verification.

![Figure 23: Four preserved static evidence files passed SHA-256 checks.](../../malware/wannacry/screenshots/23_wannacry_evidence_integrity.png)

*Figure 23: Four preserved static evidence files passed SHA-256 checks.*

## Summary of Findings

| Check | Verified result |
|---|---|
| File format | 64-bit Windows DLL (PE32+) |
| Ghidra strings | 173 defined strings |
| Function inventory | 195 entries after static analysis |
| Detection engineering | One YARA rule; four observed strings matched; one benign test did not match |
| Evidence integrity | Four of four static evidence files verified |
| Analysis limitations | Import warnings and incomplete visibility into parts of the file |

**Conclusion:** The examination identified indicators consistent with a WannaCry-associated file and supported a defensive detection rule. No ransomware execution, file encryption, installation, spread or compromise was confirmed.

[Next: Windows forensic monitoring](../../dynamic-analysis/wannacry/README.md)
