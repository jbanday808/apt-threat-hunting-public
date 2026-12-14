import "pe"

rule NJRat_Stub_Combined_Static_IOC
{
    meta:
        description = "Flags Windows .NET files with the embedded hostname pattern observed in this Stub.exe sample"
        author = "James Banday"
        version = "1.0"
        scope = "Sample-derived triage rule; not family-wide"
        reference_sha256 = "5f5a534fc3d35be3f514f82ff73fd893940ba7e76d33323ea8dd4dcca271bcde"

    strings:
        $org_c2   = "c2.hi88.org.in" wide
        $org_back = "backdoor.hi88.org.in" wide

        $deal_c2   = "c2.hi88deal.com" wide
        $deal_back = "backdoor.hi88deal.com" wide

    condition:
        pe.is_pe and
        pe.machine == pe.MACHINE_I386 and
        pe.imports("mscoree.dll", "_CorExeMain") and
        1 of ($org_*) and
        1 of ($deal_*)
}

/*
YARA rule: line-by-line explanation

Open the exact rule with GitHub line numbers:
https://github.com/jbanday808/apt-threat-hunting-public/blob/main/labs/njrat-incident-response/rules/njrat_combined_static_ioc.yar#L1-L25
Back to the hunt:
https://github.com/jbanday808/apt-threat-hunting-public/blob/main/labs/njrat-incident-response/README.md

Line numbers refer to the tested rule above. This comment is documentation only and does not change the match logic.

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
*/
