// This rule checks for the PE structure and embedded hostname pattern from
// one reviewed njRAT Stub.exe file. It reads the file without running it.
// A match is a triage lead, not proof of execution, communication, or family-wide coverage.

// Loads YARA’s PE module to read Windows executable headers and imports.
import "pe"

// Names the rule so it is easy to identify in scan results.
rule NJRat_Stub_Combined_Static_IOC
// Starts the rule.
{
    // Describes the rule. These values do not affect matching.
    meta:
        // Describes the Windows .NET hostname pattern this rule flags.
        description = "Flags Windows .NET files with the embedded hostname pattern observed in this Stub.exe sample"
        // Credits the rule author.
        author = "James Banday"
        // Records the rule version, not the YARA version.
        version = "1.0"
        // Limits the scope to a pattern derived from the reviewed sample.
        scope = "Sample-derived triage rule; not family-wide"
        // Records the reference sample’s checksum for comparison; it is not checked by this rule.
        reference_sha256 = "5f5a534fc3d35be3f514f82ff73fd893940ba7e76d33323ea8dd4dcca271bcde"

    // Lists the four embedded hostname strings. The two prefixes form separate groups.
    strings:
        // Looks for the first group’s C2 hostname in the UTF-16LE-style wide encoding.
        $org_c2   = "c2.hi88.org.in" wide
        // Looks for an alternate hostname in the first group in the same wide encoding.
        $org_back = "backdoor.hi88.org.in" wide

        // Looks for the second group’s C2 hostname in wide encoding.
        $deal_c2   = "c2.hi88deal.com" wide
        // Looks for an alternate hostname in the second group in wide encoding.
        $deal_back = "backdoor.hi88deal.com" wide

    // Starts the checks. Every expression connected by and must pass.
    condition:
        // Requires a file YARA recognizes as a Windows PE.
        pe.is_pe and
        // Requires the 32-bit x86 machine type observed in the sample.
        pe.machine == pe.MACHINE_I386 and
        // Requires the .NET runtime entry import _CorExeMain from mscoree.dll.
        pe.imports("mscoree.dll", "_CorExeMain") and
        // Requires at least one matching string from the $org_ group.
        1 of ($org_*) and
        // Also requires at least one matching string from the $deal_ group, not all four strings.
        1 of ($deal_*)
// Ends the rule.
}
