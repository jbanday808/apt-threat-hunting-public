// This rule looks for ClearFake case hostnames in saved ASCII text files.
// It reads the file without running it or contacting the listed hostnames.
// A match is a triage lead. It does not prove a connection, malware execution,
// or infection. No match does not rule out other ClearFake activity.

// Names the rule so it is easy to identify in scan results.
rule ClearFake_20261113_Hostname_IOC
// Starts the rule.
{
    // Describes the rule. These values do not affect matching.
    meta:
        // Explains which artifacts and case indicators the rule looks for.
        description = "Case-specific hostname references in preserved ASCII text artifacts"
        // Credits the rule author.
        author = "James Banday"
        // Points to the publisher’s case page.
        reference = "https://www.malware-traffic-analysis.net/2026/11/13/index.html"
        // Limits the rule to indicator triage, not malware-family detection.
        scope = "Indicator triage only; not an Amatera malware signature"
        // Records the rule version, not the YARA version.
        version = "1.0"

    // Lists one pattern for the delivery hostname and one for the follow-on hostnames.
    strings:
        // Looks for the reported delivery hostname in ASCII text, ignoring case.
        // The boundaries reject longer hostnames. A trailing DNS dot is allowed.
        $delivery = /(^|[^A-Za-z0-9_.-])d8815f-0edc4e94-b0180ec9a046a1e0b\.palegrove\.cc\.?($|[^A-Za-z0-9_.-])/ ascii nocase
        // Looks for any of the five reported follow-on hostnames.
        // The | character separates alternatives. The same boundary checks apply.
        $follow_on = /(^|[^A-Za-z0-9_.-])(brunchusher\.global|socket\.hollowick\.cc|edge\.wickenfell\.cc|we\.datanode\.in\.net|reg\.datanode\.in\.net)\.?($|[^A-Za-z0-9_.-])/ ascii nocase

    // Starts the match logic.
    condition:
        // Reports a match if either pattern is found. Both are not required.
        any of them
// Ends the rule.
}
