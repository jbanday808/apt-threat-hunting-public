# Digital forensics: disk and memory on a Windows lab VM

## Evidence screenshots

- [Disk forensics: Figures 3–33](disk/screenshots/README.md)
- [Memory forensics: Figures 34–40](memory/screenshots/README.md)
- [Separate HashWhisker hunt: Figures 1–2 and 41–49](../../hunts/hashwhisker/screenshots/README.md)

[Repository home](../../README.md) · [Disk exercise](disk/README.md) · [Memory exercise](memory/README.md) · [Separate HashWhisker hunt](../../hunts/hashwhisker/README.md)

**Goal:** Verify a forensic copy, read the same harmless file in two tools, then independently find a known process in a RAM capture. This is training, not a production incident or evidence of HashWhisker.

| Start here | You will verify | Report |
| --- | --- | --- |
| [Disk: Kali Autopsy + Windows FTK Imager](disk/README.md) | A known file is readable from two copies of the same synthetic filesystem image. | [Disk investigation report](disk/incident-report.md) |
| [Memory: FTK Imager + Volatility 3](memory/README.md) | A process you observed live is present in an authorized RAM capture. | [Memory investigation report](memory/incident-report.md) |

## The forensic process

1. **Prepare:** Get authorization and define which systems, evidence and time ranges are in scope.
2. **Identify:** List what could answer the question and what might disappear first. RAM and disk answer different questions.
3. **Preserve:** Protect originals, restrict access, use UTC and assign evidence IDs. In real cases, coordinate power and isolation decisions with the incident lead.
4. **Collect:** Record the collector, tool and version, source, UTC time, destination and integrity checksum. A live RAM capture necessarily changes some system state.
5. **Examine:** Work from a verified copy where practical. Read artifacts without executing them. Avoid mounting the practice disk image.
6. **Analyze:** Compare known values and build a short timeline. Identify what the evidence does not establish.
7. **Report:** Keep a private record of evidence handling, findings, limits, next action and owner. Never upload memory images, original logs, credentials, private addresses or unsanitized screenshots.

This lab uses the collection, examination, analysis and reporting sequence in [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final). The investigation reports are examples of training closeout, not incident declarations.
