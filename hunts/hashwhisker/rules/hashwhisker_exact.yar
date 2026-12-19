import "hash"

rule HashWhisker_Reported_Exact_File
{
    meta:
        author = "James Banday"
        version = "1.0"
        description = "Exact match for one published HashWhisker SHA-256; not a family rule"
        reference = "https://www.recordedfuture.com/research/hashwhisker-windows-rat-analysis"
    condition:
        filesize == 27136 and
        hash.sha256(0, filesize) == "fd03cd69a821f19b82f76f6f52cc2f3d13ec9714a6cf5699009644e74934c2cc"
}
