// This rule looks for ClearFake case hostnames in saved ASCII text files.
// It reads the file without running it or contacting the listed hostnames.
// A match is an indicator reference, not proof of Amatera or execution.

// Names the rule so it is easy to identify in scan results.
rule ClearFake_20261113_Hostname_IOC
// Starts the rule.
{
    // Describes the rule. These values do not affect matching.
    meta:
        // Explains which artifacts and case indicators the rule looks for.
        description = "Case-specific hostname references in preserved ASCII text artifacts"
        // Points to the publisher’s case page.
        reference = "https://www.malware-traffic-analysis.net/2026/11/13/index.html"
        // Limits the rule to indicator triage, not malware-family detection.
        scope = "Indicator triage only; not an Amatera malware signature"
        // Records the rule version, not the YARA version.
        version = "1.0"

    // Starts the two hostname patterns. ASCII and nocase mean ordinary text and case-insensitive matching.
    strings:
        // Matches the reported delivery hostname. Boundary checks exclude longer hostnames; the final dot is optional.
        $delivery = /(^|[^A-Za-z0-9_.-])d8815f-0edc4e94-b0180ec9a046a1e0b\.palegrove\.cc\.?($|[^A-Za-z0-9_.-])/ ascii nocase
        // Matches any of the five reported follow-on hostnames with the same boundary checks.
        $follow_on = /(^|[^A-Za-z0-9_.-])(brunchusher\.global|socket\.hollowick\.cc|edge\.wickenfell\.cc|we\.datanode\.in\.net|reg\.datanode\.in\.net)\.?($|[^A-Za-z0-9_.-])/ ascii nocase

    // Starts the match logic.
    condition:
        // Reports a match if either hostname pattern is present.
        any of them
// Ends the rule.
}
