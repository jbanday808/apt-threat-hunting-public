# YARA rule: line-by-line explanation

[Open the exact rule with GitHub line numbers](njrat_combined_static_ioc.yar#L1-L25) · [Back to the hunt](../README.md)

Line numbers below refer to the tested rule as published. The comments are kept here so the tested rule stays unchanged.

| Line | What it does |
| --- | --- |
| 1 | Loads YARA's PE module to inspect Windows executable headers and imports. |
| 2 | Blank line for readability. |
| 3 | Names the rule. This is the name YARA prints on a match. |
| 4 | Opens the rule body. |
| 5 | Opens the metadata section. Metadata is descriptive, not match logic. |
| 6 | Describes the Windows .NET hostname pattern the rule looks for. |
| 7 | Records the author's name. |
| 8 | Records the rule version. |
| 9 | States the scope: a sample-derived triage rule, not a family-wide detector. |
| 10 | Records the reference sample's SHA-256. This does not make the rule an exact-hash check. |
| 11 | Blank line for readability. |
| 12 | Starts the strings section. |
| 13 | Names the first hostname from the first domain group. `wide` matches the observed UTF-16LE-style encoding. |
| 14 | Names the alternate hostname in that first group, with the same encoding. |
| 15 | Blank line separating the groups. |
| 16 | Names the first hostname from the second domain group. |
| 17 | Names the alternate hostname in that second group. |
| 18 | Blank line before the match logic. |
| 19 | Starts the condition. Every clause connected by `and` must pass. |
| 20 | Requires a valid PE file as recognized by YARA. |
| 21 | Requires the Intel i386 machine type, the 32-bit x86 format seen in the reviewed file. |
| 22 | Requires the `mscoree.dll` import `_CorExeMain`, the .NET runtime entry import observed in the sample. |
| 23 | Requires at least one string whose identifier begins with `$org_`. Repeating one string does not satisfy the other group. |
| 24 | Also requires at least one string whose identifier begins with `$deal_`. It does not require all four strings. |
| 25 | Closes the rule. |

**What a match means:** A Windows executable matches the tested PE structure and embedded hostname pattern. A match does not prove family attribution, execution, or communication with the hostnames.

**Observed lab result:** The rule matched `Stub.exe` at eight string offsets and did not match `/bin/ls`. The Linux file cannot satisfy the PE requirement, so it is an initial control only. A useful next test is a set of known-good 32-bit Windows .NET files.

Reference: [YARA PE module](https://yara.readthedocs.io/en/latest/modules/pe.html).
