// This rule checks whether a file is an exact copy of the published
// HashWhisker sample. It reads the file without running it.
// A match does not prove the file ran. No match does not rule out other versions.

// Gives YARA the ability to calculate a digital checksum.
import "hash"

// Names the rule so it is easy to recognize in the results.
rule HashWhisker_Reported_Exact_File
// Starts the rule.
{
    // Starts the notes about the rule. These notes do not affect matches.
    meta:
        // Credits the person who wrote the rule.
        author = "James Banday"
        // Records this rule's version, not the version of YARA.
        version = "1.0"
        // Explains that the rule checks for one exact file, not the entire malware family.
        description = "Exact match for one published HashWhisker SHA-256; not a family rule"
        // Links to the research that published the checksum.
        reference = "https://www.recordedfuture.com/research/hashwhisker-windows-rat-analysis"
    // Starts the checks that must pass for YARA to report a match.
    condition:
        // Requires a file size of exactly 27,136 bytes AND a matching checksum.
        filesize == 27136 and
        // Calculates SHA-256 from the first byte to the end of the file. The long
        // string in quotes is the published checksum; the two values must match exactly.
        hash.sha256(0, filesize) == "fd03cd69a821f19b82f76f6f52cc2f3d13ec9714a6cf5699009644e74934c2cc"
// Ends the rule.
}
