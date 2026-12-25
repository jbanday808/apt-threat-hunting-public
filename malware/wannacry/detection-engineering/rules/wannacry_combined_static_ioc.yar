rule WannaCry_Combined_Static_IOC  // Name of the defensive detection rule.
{  // Start of the rule.
    meta:  // Information describing the rule.
        description = "Defensive detection for WannaCry-related static traits from the completed investigation"  // Explains what the rule detects.
        author = "James Banday"  // Identifies the rule author.
        incident_id = "INC2026-1225-WANNACRY"  // Links the rule to the investigation.
        malware_family = "WannaCry"  // Identifies the malware family.
        sha256 = "6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53"  // Verified sample fingerprint for reference only.
        version = "1.0"  // Tracks the rule version.
        scope = "Defensive lab validation only; no malware sample is included in this repository"  // Explains the defensive lab scope.

    strings:  // Text patterns to search for in a file.
        $s1 = "mssecsvc.exe" fullword ascii wide nocase  // Looks for the required WannaCry-associated filename.
        $s2 = "launcher.dll" fullword ascii wide nocase  // Looks for the observed DLL filename.
        $s3 = "PlayGame" fullword ascii wide  // Looks for the observed function name.
        $s4 = "WINDOWS" fullword ascii wide nocase  // Looks for the Windows-related text reference.

    condition:  // Requirements that must be met for a match.
        uint16(0) == 0x5A4D and  // Checks for the Windows MZ file-header signature.
        filesize < 1200KB and  // Requires a file smaller than 1,200 KB.
        $s1 and  // Requires a match on the first string.
        2 of ($s*)  // Requires at least two of the four strings, including $s1.
}  // End of the rule.
