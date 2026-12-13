# ShadowWraith: Windows threat hunt

**Status, December 13, 2026:** No exact matches for Microsoft's two ShadowWraith SHA-256 hashes in the process-start records reviewed on one Windows lab host. Network and in-memory coverage were not verified. No local incident or root cause was established.

[Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/11/shadowwraith-frostymorph-reverse-engineering-secret-blizzards-net-arsenal/) describes ShadowWraith as a Windows .NET backdoor and assesses with moderate confidence that Storm-2453 is a subgroup of Secret Blizzard. This is separate from APT29. The three FrostyStash hashes in the same report were not counted as ShadowWraith indicators.

## 1. What Splunk showed

- **Scope:** One lab host, `WINHUNT01`. The hunt used a rolling seven-day search on December 12, 2026 HST; the exact fixed start and stop times were not preserved.
- **Coverage:** A follow-up search showed 7,238 Sysmon Event ID 1 process-start records with SHA-256 values. A separate check returned Event ID 22 DNS events. Event IDs 3 (network connection) and 11 (file creation) did not appear in the coverage check; that does not prove that no connections or file writes occurred. The rolling coverage and match searches were separate.
- **Result:** Zero exact matches for the two published ShadowWraith SHA-256 indicators in the reviewed process-start records. A known-file hash comparison does not rule out variants, unlogged execution, or in-memory activity.
- **Control:** A harmless PowerShell DNS lookup reached Splunk as Event ID 22. That confirms one DNS event was collected, not continuous network coverage. No live malware was run on the lab host.

## 2. What VirusTotal showed

**Static metadata.** The SHA-256 displayed for `dbhost.exe` exactly matches the sample Microsoft analyzed: `c215f5a83d31fcf0e4c09866676c553a934c0885aed6914c41cbce9b56bc7f16`. The Details screenshot showed a 39,424-byte file, .NET-related classifications, and 36 of 60 vendors flagging it at capture. The tally is not a confidence percentage. VirusTotal's PE label and Microsoft's description of the architecture are not independent verification of bitness; no local header inspection was performed.

![Cropped VirusTotal Details screenshot showing the full SHA-256, file size, and vendor tally](assets/01_virustotal-details.png)

**Third-party dynamic observations.** VirusTotal's Activity Summary shows HTTP POST entries; one displayed HTTP status 200. It also lists DNS resolutions, IP traffic, and separate domain and URL strings found in memory. The screenshot does not establish which process sent the POST, what it contained, whether the destination was attacker-controlled, or whether data was stolen. A string found in memory is not an observed connection. No destinations were contacted for this hunt.

![Redacted VirusTotal Activity Summary showing HTTP POST entries and a displayed 200 status](assets/02_virustotal-network-summary.png)

## 3. First alert to root cause: what to do on a future hit

| Phase | Analyst action |
| --- | --- |
| Preparation | Record the host, time window, sources, and collection gaps. Verify a harmless process start and its SHA-256 reach Splunk. |
| Detection | Open the original event behind an alert. Distinguish an exact hash in an execution record from a file merely present on disk. |
| Analysis | Trace the execution to its parent process using the Sysmon process GUIDs. Corroborate delivery with matching endpoint, mail, or download records. Attribute network activity only if it can be tied to the process. Leave initial access unknown if the records do not support it. |
| Containment | For a real verified incident, preserve relevant evidence and coordinate isolation under the approved response process. |
| Eradication | Remove verified artifacts and persistence or rebuild as appropriate. Fix the entry path if established. |
| Recovery | Verify normal service, endpoint protection, and log delivery before restoring access. Monitor for recurrence. |
| Post-incident activity | Record confirmed facts, unknowns, and owners. For this lab, verify Sysmon Event ID 3 and test exact, non-matching, and missing hashes with synthetic records. |

This is a defensive checklist aligned with [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), not a record of containment or recovery actions already taken. The next public-evidence check is to see whether the same sandbox report ties the POST to the sample or a child process. Until then, the originating process is unconfirmed.
