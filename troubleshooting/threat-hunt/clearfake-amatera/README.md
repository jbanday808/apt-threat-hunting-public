# ClearFake hunt: Troubleshooting, errors, and fixes

**What is troubleshooting?** Troubleshooting means identifying why a tool or search did not produce the expected result. For example, a search may return no records because the selected workspace or time range is wrong. Verify the fix without treating missing data as proof of safety.

[Back to the hunt walkthrough](../../../threat-hunt/clearfake-amatera/README.md)

Use this page if a step fails or gives an unexpected result. The walkthrough stays in the main guide.

| Symptom | Fix |
| --- | --- |
| Archive not found, or only a small notes ZIP exists | Use the publisher’s 39.4 MB infection PCAP archive and confirm its filename and location. |
| Suricata says the PCAP filename is empty | Set `PCAP` again in this shell and confirm it with `ls -lh -- "$PCAP"`. |
| Suricata cannot write to the system log directory | Specify a writable per-run path using `-l`. Do not loosen permissions on system logs. |
| Multiple replays used one output folder | Repeat once in a fresh folder before counting alerts, so older rows do not inflate the result. |
| Zeek has no hostname for a flow | Check sensor/capture coverage, then DNS and packet metadata. Encrypted or unavailable SNI is a visibility limit, not proof of no contact. |
| Exact UIDs differ on a new Zeek run | Use the UIDs from that run’s `ssl.log`, not the case examples, when looking up `conn.log`. |
| The Kali terminal shows a list of folders when checking for YARA | That is tab completion, not a version check. Clear the line, run `yara --version`, and press Enter. |
| YARA reports a missing rule or an empty test directory variable | Use the same terminal where you set the test-folder variable. Confirm the folder and the `.yar` file exist before scanning. |
| YARA prints nothing for the lookalike test | No match is expected. Check for an error, then confirm the same rule reports a match for the positive test before scanning `ssl.log`. |

[All troubleshooting guides](../../README.md)
