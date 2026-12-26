import "hash"  // Enables SHA-256 fingerprint checking.

rule QuasarRAT_Combined_Static_IOC  // Name of the detection rule.
{  // Start of the rule.
    meta:  // Information describing the rule.
        description = "Defensive detection for the verified QuasarRAT-associated sample"  // Explains what the rule detects.
        author = "James Banday"  // Identifies the author.
        incident_id = "INC2026-1226-PATCHWORK"  // Links to the investigation.
        malware_family = "QuasarRAT-associated"  // Records the reported family.
        sha256 = "b6d48c125cbc7e307594d69991faeb8b8be83bf3c1ad47fe882fa6a55bee2850"  // Verified file fingerprint.
        version = "1.0"  // Tracks the rule version.
        scope = "Defensive lab validation only; Patchwork attribution unverified"  // Defines the investigation scope.

    strings:  // Text patterns observed during static analysis.
        $s1 = "BraveBrowserSetup" fullword ascii  // Matches the installer-name reference.
        $s2 = "BraveBrowserSetup-BRV010.exe" fullword wide  // Matches the observed Unicode filename.

    condition:  // Requirements for a detection.
        uint16(0) == 0x5A4D and  // Checks the Windows MZ header.
        filesize == 3279200 and  // Checks the verified sample size.
        all of ($s*) and  // Requires both observed strings.
        hash.sha256(0, filesize) == "b6d48c125cbc7e307594d69991faeb8b8be83bf3c1ad47fe882fa6a55bee2850"  // Requires the exact verified fingerprint.
}  // End of the rule.
