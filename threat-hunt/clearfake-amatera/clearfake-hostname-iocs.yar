rule ClearFake_20261113_Hostname_IOC
{
    meta:
        description = "Case-specific hostname references in preserved ASCII text artifacts"
        reference = "https://www.malware-traffic-analysis.net/2026/11/13/index.html"
        scope = "Indicator triage only; not an Amatera malware signature"
        version = "1.0"

    strings:
        $delivery = /(^|[^A-Za-z0-9_.-])d8815f-0edc4e94-b0180ec9a046a1e0b\.palegrove\.cc\.?($|[^A-Za-z0-9_.-])/ ascii nocase
        $follow_on = /(^|[^A-Za-z0-9_.-])(brunchusher\.global|socket\.hollowick\.cc|edge\.wickenfell\.cc|we\.datanode\.in\.net|reg\.datanode\.in\.net)\.?($|[^A-Za-z0-9_.-])/ ascii nocase

    condition:
        any of them
}
