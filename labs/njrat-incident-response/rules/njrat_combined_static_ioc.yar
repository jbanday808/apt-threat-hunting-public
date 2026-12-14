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
