# YARA rule: line-by-line explanation

[Open the annotated rule](njrat_combined_static_ioc.yar) · [Back to the hunt](../../../threat-hunt/njrat/README.md)

**What is YARA?** YARA is a tool that searches files for specified patterns. For example, an analyst can look for several pieces of text identified in a known sample. YARA examines a file without running it; a match is a clue, not proof of execution or compromise.

The explanation is now directly above each relevant line in the rule. The inline comments do not change matching: the file must be a 32-bit Windows PE with the .NET entry import and at least one wide hostname from each of the two groups. The reference SHA-256 is metadata, not an exact-file condition.

**What a match means:** A Windows executable matches the tested PE structure and embedded hostname pattern. A match does not prove family attribution, execution, or communication with the hostnames.

**Observed lab result:** The rule matched `Stub.exe` at eight string offsets and did not match `/bin/ls`. The Linux file cannot satisfy the PE requirement, so it is an initial control only. A useful next test is a set of known-good 32-bit Windows .NET files.

Reference: [YARA PE module](https://yara.readthedocs.io/en/latest/modules/pe.html).
