# MITRE ATT&CK mapping: RKPRootkit

**What is MITRE ATT&CK?** MITRE ATT&CK is a reference that describes known attacker behaviors. For example, it includes a technique for using a valid account without authorization. A tactic is the attacker's goal; a technique is how that goal may be pursued. A mapping alone does not prove local activity.

[Threat hunt guide](README.md) · [Hunt report](../../incident-response/rkprootkit/threat-hunt-report.md)

**Scope:** One authorized Windows lab host, December 20, 2026, 17:30–18:30 UTC (7:30–8:30 a.m. HST).

ATT&CK names what an adversary does. Use this table to connect the hunt to possible behaviors, not to label the lab as a compromise. **No adversary technique was confirmed.** The sample was copied for training, and Defender detected and quarantined the Downloads copy. Neither fact shows that the driver loaded.

| Technique | What it means | What the evidence supports |
| --- | --- | --- |
| [T1014 · Rootkit](https://attack.mitre.org/techniques/T1014/) | Hiding software or activity from normal system inspection. | **Hunt context only.** No exact checksum match in 21 retained Sysmon Event 6 records with SHA-256, and no Event 6 records in the scoped hour. Driver loading in that hour was **not assessed**; concealment was not demonstrated. Even a matching load record would not, by itself, prove concealment. |
| [T1543.003 · Windows Service](https://attack.mitre.org/techniques/T1543/003/) | Creating or changing a Windows service to run code, sometimes for persistence. | **Checked, not observed in the reviewed records.** No System Event 7045 entries appeared in the scoped hour. This does not rule out changes to an existing service or other ways a driver could load. |
| [T1068 · Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) | Exploiting a flaw to gain higher access. | **Not assessed.** The file format and antivirus label do not establish exploitation, abuse of a vulnerable driver, or a change in privileges. |
