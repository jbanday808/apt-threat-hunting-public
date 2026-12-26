# RKPRootkit: static analysis on Kali

[Malware case overview](../../malware/rkprootkit/README.md) · [Command reference](../../malware/rkprootkit/command-reference.md) · [Incident report](../../incident-response/rkprootkit/malware-report.md) · [Screenshot index](../../malware/rkprootkit/screenshot-plan.md) · [Dynamic analysis and response](../../dynamic-analysis/rkprootkit/README.md)

## Case overview

**What is static malware analysis?** Static malware analysis examines a suspicious file without running it. For example, an analyst can compare a file's fingerprint, format and readable text with published information. This helps identify the sample without proving its runtime behavior.

- **Goal:** Identify a Windows driver from an authorized archive without executing it.
- **Setup:** Offline Kali VM, 7-Zip, checksum and file inspection tools, and an archive already in authorized custody. No archive? Read the recorded findings.
- **What you did:** [Start with Step 1](#step-1-verify-the-sample-on-kali). Verify the checksum, identify the file type, and review readable strings.
- **What you found:** The archive entry matched the recorded SHA-256 and was identified as a native x86-64 Windows PE32+ file. [Incident report](../../incident-response/rkprootkit/malware-report.md)
- **What you’d do differently:** Use independent logs to assess runtime behavior. Header and string matches do not show the driver loaded.

**Goal:** Identify one CAT 0 training sample from an authorized archive without executing or saving a standalone driver. If you don't have the archive, read the verified findings below as a metadata-only walkthrough, then try the harmless Windows control.

## Tools and software used

| Tool | What it does | How it was used |
|---|---|---|
| Kali Linux / Bash | Provides a separate analysis environment. | Reviewed the authorized archive. |
| 7-Zip | Lists archived files and reads their contents. | Verified the selected entry without saving a standalone driver. |
| SHA-256 | Creates a digital fingerprint. | Compared the selected entry with its published SHA-256. |
| File | Identifies the actual file format. | Confirmed native Windows PE32+ format. |
| Strings / grep | Extracts and searches readable text. | Reviewed certificate-related and generic device text references. |

## Step 1: Verify the sample on Kali

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file. For example, an analyst can compare a known fingerprint with a working copy to check whether its contents changed.

Use an offline Kali lab and an authorized archive already in your custody. Do not run the sample, extract a standalone driver, or bring it into Windows for this exercise.

**Figure 01.** Public PE metadata and the sample checksum; this does not establish execution.

![Public PE metadata and the sample checksum; this does not establish execution.](../../malware/rkprootkit/static/screenshots/01_virustotal_file_properties.png)

**Figure 02.** Public family label, file size, and checksum for the indexed driver.

![Public family label, file size, and checksum for the indexed driver.](../../malware/rkprootkit/static/screenshots/02_malwarebazaar_family_metadata.png)

Set the archive path first.

~~~bash
ZIP='/path/to/authorized-evidence.zip'
~~~

**What it does:** Sets the path to the authorized ZIP. Replace the example with your own archive path.

**Figure 03.** Kali lists the ZIP before any standalone driver was saved.

![Kali lists the ZIP before any standalone driver was saved.](../../malware/rkprootkit/static/screenshots/03_archive_present.png)

**Figure 06.** The ZIP was moved to a private Kali evidence folder.

![The ZIP was moved to a private Kali evidence folder.](../../malware/rkprootkit/static/screenshots/06_private_sample_storage.png)

Record the full archive SHA-256 separately from the driver checksum.

~~~bash
sha256sum -- "$ZIP"
~~~

**What it does:** Calculates the SHA-256 of the ZIP container, not of the file inside it.

List the entry before setting its exact name.

~~~bash
7z l "$ZIP"
~~~

**What it does:** Lists the archive contents and sizes without extracting the files.

**Figure 04.** One 177,296-byte driver entry is listed without extracting it to disk.

![One 177,296-byte driver entry is listed without extracting it to disk.](../../malware/rkprootkit/static/screenshots/04_archive_entry_listing.png)

~~~bash
MEMBER='58b7af8b7155b9adca5610fc5b6429b09e0101504d63b673cf5258c7b9631d65.sys'
~~~

**What it does:** Stores the exact entry name so later commands read the intended file.

Read-test the archive entry. Enter the archive password at the prompt if authorized; do not put it in the command history.

~~~bash
7z t "$ZIP" "$MEMBER"
~~~

**What it does:** Checks whether 7-Zip can read and validate the chosen entry without writing it to disk.

**Figure 07.** 7-Zip successfully tested the archived entry without saving a driver.

![7-Zip successfully tested the archived entry without saving a driver.](../../malware/rkprootkit/static/screenshots/07_seven_zip_test_ok.png)

~~~bash
set -o pipefail
~~~

**What it does:** Makes a pipeline report failure if any command in it fails, including the archive reader.

~~~bash
7z x -so "$ZIP" "$MEMBER" | sha256sum && printf 'Archive entry read successfully\n'
~~~

**What it does:** Reads the entry directly into the checksum tool and prints a success message only if the pipeline succeeds.

The command streams bytes to the checksum tool without saving the driver. Match all 64 characters and require the success line. An empty input digest beginning **e3b0c442** is not a sample match. In this lab, UnZip reported unsupported ZIP compatibility and produced no bytes; 7-Zip test and stream worked.

**Figure 08.** The streamed driver checksum matched the public reference.

![The streamed driver checksum matched the public reference.](../../malware/rkprootkit/static/screenshots/08_sample_sha256_verified.png)

**Figure 05.** The empty-stream checksum did not verify the driver.

![The empty-stream checksum did not verify the driver.](../../malware/rkprootkit/static/screenshots/05_unzip_empty_checksum.png)

| Item | Verified SHA-256 |
| --- | --- |
| Archive | Recorded privately; separate from driver checksum |
| Driver entry | 58b7af8b7155b9adca5610fc5b6429b09e0101504d63b673cf5258c7b9631d65 |

## Step 2: Identify the file and review strings

**What is a Portable Executable (PE)?** PE is a standard Windows file format used for programs, supporting libraries and drivers. For example, PE32+ identifies the 64-bit format. The format describes how a file is organized, not whether Windows loaded it.

**What are strings?** Strings are readable pieces of text stored inside a file. For example, a file can contain a filename, message or website address. Text references do not prove that the program contacted a website or performed an action.

~~~bash
7z x -so "$ZIP" "$MEMBER" | file -
~~~

**What it does:** `7z x -so` streams the selected ZIP entry. `file -` reads that stream and reports the file format and processor type without saving or running the driver.

**Figure 09.** Kali identified a native x86-64 Windows PE32+ file with six sections.

![Kali identified a native x86-64 Windows PE32+ file with six sections.](../../malware/rkprootkit/static/screenshots/09_native_pe_metadata.png)

~~~bash
umask 077
~~~

**What it does:** `umask 077` makes newly created reports and folders private to your account by default.

~~~bash
REPORT=$(mktemp -d "$HOME/rkp-static.XXXXXX")
~~~

**What it does:** `mktemp -d` creates a uniquely named folder. `REPORT` stores its path for the next commands.

~~~bash
7z x -so "$ZIP" "$MEMBER" | strings -a -n 8 > "$REPORT/ascii.txt"
~~~

**What it does:** `strings -a -n 8` scans for runs of eight or more printable characters. `>` saves the results to `ascii.txt`.

~~~bash
7z x -so "$ZIP" "$MEMBER" | strings -a -e l -n 8 > "$REPORT/utf16le.txt"
~~~

**What it does:** `-e l` tells `strings` to look for UTF-16 little-endian text, common in Windows files. The matches go into `utf16le.txt`.

~~~bash
grep -inE '\.sys|\.pdb|https?://|\\Driver\\|\\Device\\|\\DosDevices\\' "$REPORT/ascii.txt" "$REPORT/utf16le.txt"
~~~

**What it does:** `grep -inE` searches both reports without case sensitivity (`-i`), shows line numbers (`-n`), and uses `-E` to match several patterns at once. The results are clues, not proof the driver ran.

**Figure 10.** The targeted strings search returned a generic device path, not runtime evidence.

![The targeted strings search returned a generic device path, not runtime evidence.](../../malware/rkprootkit/static/screenshots/10_generic_device_string.png)

**Verified in this lab:** 177,296 bytes; Windows PE32+, native subsystem, x86-64, six sections. The strings included Microsoft certificate-related URLs and a generic device-path prefix, but no specific device name was identified by the targeted search. Do not visit the URLs. Strings do not prove a valid signature or network contact.

See the [MITRE ATT&CK mapping](../../threat-hunt/rkprootkit/mitre-attack.md) for the distinction between lab observations and possible adversary behavior.

## Findings and limitations

| Check | What was found | What it means |
|---|---|---|
| Identity | 177,296-byte archive entry matched the published SHA-256. | The exact file identity was verified. |
| Format | Native x86-64 Windows PE32+ with six sections. | The file structure was identified without loading it. |
| Text | Certificate-related URLs and generic device-path text. | Static clues only; no specific device use or network contact established. |

**Conclusion:** Static inspection confirmed file identity, not execution.

## Mitigations

- **Keep the sample contained:** Store it in restricted, unsynced storage. Use an offline analysis environment, read it without executing it, and do not republish the archive or driver.
- **Use the exact checksum for triage:** Check approved telemetry for this file’s full SHA-256. Treat a match as evidence of the identified file in that record, not evidence of execution or coverage of other variants.
- **Do not block on weak clues:** A certificate URL or generic device string is not enough to flag a host or block a domain. Validate any detection rule on harmless controls before using it, and record what was not tested.
