# Proactive njRAT threat hunt

**Hunt date:** December 13, 2026 HST (December 14 UTC for the Splunk checks).  
**Disposition:** Real lab observations. No incident confirmed.

[Incident report](incident-report.md) · [Seven-phase response and mitigation](incident-response.md) · [Screenshot evidence](evidence.md) · [MITRE ATT&CK mapping](mitre-attack.md) · [YARA rule line-by-line explanation](rules/README.md)

## Scenario and scope

Static inspection of one Windows executable in Kali surfaced a file fingerprint and eight embedded hostnames. The proactive hunt checked whether the exact file ran or whether any of the exact hostnames appeared in retained Sysmon events from one separate Windows lab host. The hunt was read-only; no live sample was executed as part of this case, and no extracted destinations were contacted.

This is an njRAT lab case, not an APT29 campaign or a simulated incident. [MITRE ATT&CK: njRAT (S0385)](https://attack.mitre.org/software/S0385/) provides family context. The sample's family label comes from MalwareBazaar.

## 1. Turn static evidence into search leads

- Kali identified `Stub.exe` as a 22,528-byte, 32-bit Windows .NET executable. Its SHA-256 matched the MalwareBazaar and VirusTotal reports.
- PE inspection showed `.text`, `.rsrc`, `.reloc`, a CLR header, and the native `mscoree.dll!_CorExeMain` import. Packing was not established.
- Static Unicode strings contained 16 URLs representing eight unique hostnames. A historical VirusTotal URL report flagged one of the URLs with 16/94 vendor detections. The URLs are search leads, not verified command-and-control or evidence of a connection.
- The sample-derived [`NJRat_Stub_Combined_Static_IOC` YARA rule](rules/njrat_combined_static_ioc.yar) matched `Stub.exe` at eight string offsets. It did not match the Linux control. This checks the observed pattern in one sample; the Linux control does not establish a false-positive rate for Windows software, and family-wide detection was not validated. The reference hash in the rule metadata identifies the test sample; it is not part of the match condition.

## 2. Hunt the executable hash and the exact hostnames

Use authorized data only. Replace `YOUR_LAB_HOST` with the hostname in your own authorized environment. The two searches below reproduced the review against the retained records visible in Splunk at the time. For a repeat review, pick and record explicit start and end times; `All time` describes what was searchable, not the host's entire history.

### Process-start evidence

This search counts records with and without an extractable SHA-256 before interpreting matches.

```spl
index=sysmon host="YOUR_LAB_HOST" EventCode=1
| rex field=Hashes "(?i)SHA256=(?<sha256>[0-9a-f]{64})"
| eval indicator_match=if(lower(sha256)="5f5a534fc3d35be3f514f82ff73fd893940ba7e76d33323ea8dd4dcca271bcde",1,0)
| stats count AS process_starts count(sha256) AS with_sha256 sum(indicator_match) AS exact_matches
| eval without_sha256=process_starts-with_sha256
```

**Result:** 11,540 process starts, all with SHA-256, and zero exact matches. This finds no evidence of this exact file executing in those records. It does not rule out variants or execution outside the collected data.

### DNS and connection-hostname evidence

The hostnames below are search strings taken from the file, not destinations to visit. Separating Event 22 from Event 3 avoids treating DNS as proof of a connection.

```spl
index=sysmon host="YOUR_LAB_HOST" EventCode IN (22,3)
| eval observed_host=case(EventCode=22,QueryName,EventCode=3,DestinationHostname)
| eval observed_host=lower(replace(trim(observed_host),"[.]$",""))
| eval observed_host=if(in(observed_host,"","-"),null(),observed_host)
| eval indicator_match=if(in(observed_host,"hi88.org.in","www.hi88.org.in","c2.hi88.org.in","backdoor.hi88.org.in","hi88deal.com","www.hi88deal.com","c2.hi88deal.com","backdoor.hi88deal.com"),1,0)
| stats count AS events count(observed_host) AS with_hostname sum(indicator_match) AS exact_matches BY EventCode
```

**Result:** Three Event 22 DNS records with hostnames, zero exact matches. No Event 3 rows appeared in this hunt, so historical connection activity was not assessed. This query also does not assess IP-only connections.

## 3. Verify a gap with a benign control

After the hunt, one authorized PowerShell TCP connection from the Windows lab VM to the lab Splunk receiver generated Sysmon Event 3. The local record and the Splunk record matched on event record ID, process GUID, and destination. This verified collection and delivery for **one benign event**, not historical coverage or contact with an njRAT indicator.

## Disposition and next actions

No incident was confirmed. Initial access, persistence, and data loss were not established, so no incident root cause was assigned. No containment or eradication was performed. Preserve the underlying evidence privately, track Event 3 coverage over a fixed interval, and test the sample-derived YARA rule against known-good 32-bit Windows .NET files before considering wider deployment. Use the embedded hostnames as context for review, not as stand-alone evidence of compromise.
