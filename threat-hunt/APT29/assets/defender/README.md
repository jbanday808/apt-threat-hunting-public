# Defender, Sentinel, and Splunk lab screenshots

These are sanitized lab evidence and setup examples. The earlier screenshots 01–24 remain in place. Browser and account details were cropped out of the new Splunk images; the Windows control omits raw event details and masks the host.

**How to read the screenshots:** Each numbered figure documents a recorded step or result. For example, a successful log-matching screenshot shows that a specific record was found; it does not establish a broader incident. Public images are evidence references, not raw private records.

## AndroSnitch and hunt coverage

| No. | Screenshot | What it shows |
| --- | --- | --- |
| 25 | [Splunk source inventory](25_splunk-source-retention-inventory.png) | The oldest visible records were from December 6; no campaign-window Android feed was verified. |
| 26 | [Synthetic SHA-256 test](26_androsnitch-synthetic-sha256-test.png) | One deliberately seeded match and one missing hash. Not a detection. |
| 27 | [Benign PowerShell DNS control](27_powershell-benign-dns-control.png) | An ordinary lookup of `example.com` on Windows. |
| 28 | [Windows control in Splunk](28_splunk-sysmon-dns-control.png) | One matching Sysmon event; no Android coverage is implied. |
| 29 | [Indicator form](29_androsnitch-indicator-form.png) | Draft controls for kill chains and indicator fields. |
| 30 | [Validity and relationship fields](30_androsnitch-indicator-validity.png) | Draft form, not evidence of a saved record. |
| 31 | [Kill-chain controls in a draft](31_androsnitch-kill-chain-draft.png) | Shows where the controls are; **do not copy the draft selections**. Use **Mitre → Collection** for this payload. |
| 32 | [Sentinel indicator query](32_sentinel-androsnitch-indicator-query.png) | Exact published SHA-256 is queryable and not deleted; this does not show device activity or a block. |

Continue with the [Splunk walkthrough](../../beginner-spl-walkthrough.md#8-androsnitch-coverage-and-sha-256-practice) or [Defender indicator guide](../../iocs/defender-indicator-guide.md#8-verify-a-standalone-androsnitch-indicator).
