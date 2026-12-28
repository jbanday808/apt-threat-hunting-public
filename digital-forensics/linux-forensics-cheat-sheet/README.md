# Linux Forensics Cheat Sheet

[Digital Forensics index](../README.md) · [Synthetic Linux disk lab](../linux-dfir-cron/README.md) · [Troubleshooting: Errors and Fixes](../../troubleshooting/digital-forensics/linux-forensics-cheat-sheet/README.md)

## Case overview

**What is digital forensics?** Digital forensics is the process of collecting, protecting and examining evidence from computers to understand what happened. For example, an analyst can examine a saved log or a copy of a disk to identify relevant activity without changing the original.

- **Goal:** Practice reading Linux security records and verifying a working forensic image.
- **Setup:** Kali practice VM, synthetic logs, common shell tools, and Autopsy for the disk exercise.
- **What you did:** [Follow Steps 1–9](#step-1-prepare-your-workspace-and-choose-the-right-logs), or open the step for the evidence you have.
- **What you found:** The inline figures show how to read login and audit records and verify a practice image. This is not a production incident.
- **What you’d do differently:** Check which log sources were enabled before treating missing entries as evidence of no activity.

A beginner reference for reviewing Linux logs, inspecting files, and examining a disk image. Use authorized systems and verified copies. This is a training recap, not a production incident report.

Follow Steps 1–9 in order, or use the commands as a quick reference. The figures were captured on December 19, 2026 HST. Figures 2–5 use synthetic records; Figures 1 and 6–13 show the Kali practice system and synthetic disk exercise. Local identifiers were redacted.

## Tools and software used

| Tool | What it does | How it was used in the investigation |
|---|---|---|
| Kali Linux / Bash | Provide a Linux practice environment. | Reviewed logs and worked with synthetic evidence. |
| journalctl / dmesg / uname | Display Linux system and startup information. | Reviewed retained boots, kernel messages and system details. |
| grep / last / lastb | Search text and review recorded login activity. | Checked sign-in and audit records. |
| file / stat / sha256sum | Identify a file, inspect its metadata and verify its fingerprint. | Documented file characteristics and checked the practice image. |
| tcpdump / curl | Capture packets and send an authorized test request. | Practiced local network evidence collection. |
| Autopsy / Ext2 tools / dd | Create, copy and examine storage images. | Worked with the synthetic disk and verified a working copy. |

## Step 1: Prepare your workspace and choose the right logs

**What are log files?** Log files are records a computer saves about activity. For example, an authentication log can show successful or failed sign-in attempts. Each log covers different activity, so check which logs were available.

Work from a private lab folder with authorized copies of the logs. Save your notes and screenshots separately from the evidence. For the commands below, replace example file paths with paths to your own copies.

### Directory overview

- **`/var/log/`**: Start here for system, authentication, boot, and login records. The entries below are files inside this directory, not directories themselves.

- **`/var/log/audit/`**: Common location for detailed Linux Audit events when `auditd` is configured. What gets recorded depends on the audit rules.

- **`/home/<user>/`**: A user’s personal directory. It may hold shell history, user settings, and files relevant to an investigation.

- **`/var/www/html/`**: A common web server document root. Check it when investigating an unexpected upload or web file. Verify the actual location in the server configuration.

| Location | What to look for |
| --- | --- |
| `/var/log/syslog`, `/var/log/messages` | General system events, service status changes, warnings, and errors. Availability varies by distribution. |
| `/var/log/auth.log`, `/var/log/secure` | SSH, sudo, and authentication events. The first is common on Debian/Ubuntu and the second on Red Hat systems with text logging. |
| `/var/log/audit/audit.log` | Linux Audit records, if collected. Some labs put a supplied copy elsewhere. |
| `/var/log/boot.log`, `/var/log/dmesg` | Startup or kernel messages when these files exist. On systemd, try the journal as well. |
| `/var/log/wtmp`, `/var/log/btmp` | Binary session and failed-login records. Use `last` and `lastb` respectively, if available. |
| `/var/log/faillog` | Legacy login-failure counters, if present. `faillog -a` displays them on systems that use this file. |
| `/home/<user>/` | User files and any shell history. History is a lead, not proof a command ran. |
| `/var/www/html/` | Common web document root. Review file metadata and audit records without executing files. |

## Step 2: Record the kernel release and time

**What is the Linux kernel?** The kernel is the central part of Linux that manages the computer's hardware and running programs. For example, it helps an application use memory or access a file. Recording its version helps identify which system was examined.

```bash
uname -r
```

**What it does:** Shows the Linux kernel release, not the distribution version.

Prints the running kernel release. Use `uname -a` for a broader system summary.

```bash
date -u
```

**What it does:** Prints the current time in UTC for your notes.

Records the current UTC time. Note the source timezone before aligning logs.

**Figure 1.** Kali kernel release, architecture, and capture time. The terminal shows December 20 in UTC, which was still December 19 in Hawaiʻi.

![Kali kernel release, architecture, and capture time. The terminal shows December 20 in UTC, which was still December 19 in Hawaiʻi.](screenshots/01_kali_kernel_utc.png)

## Step 3: Review SSH logins and session activity

**What is SSH?** SSH (Secure Shell) is a method of connecting to another computer remotely through an encrypted connection. For example, an authorized administrator may use SSH to manage a Linux server. A failed login is a sign-in attempt, not proof of unauthorized access.

Set `AUTH` to the path of an authorized log copy. Use `last -f ./wtmp` and `lastb -f ./btmp` to read local copies of the binary records, if the installed tools support them.

```bash
AUTH=./auth.log
```

**What it does:** Points the next commands at your working copy of the authentication log.

```bash
grep -nE 'sshd.*Accepted ' "$AUTH"
```

**What it does:** Finds successful SSH authentications and shows the matching line numbers.

Lists successful SSH authentication. `Accepted publickey` means the account used a key.

```bash
grep -nE 'session opened|session closed' "$AUTH"
```

**What it does:** Finds session-open and session-close records with line numbers.

Shows recorded session starts and ends; check the service name before calling them SSH sessions.

**Figure 2.** A synthetic SSH log shows an accepted public-key login and matching session open and close entries.

![A synthetic SSH log shows an accepted public-key login and matching session open and close entries.](screenshots/02_ssh_key_and_sessions.png)

```bash
grep 'sshd' "$AUTH" | sed -nE 's/.*Failed password for (invalid user )?([^ ]+) from [^ ]+ port .*/\2/p' | sort | uniq -c | sort -nr
```

**What it does:** Counts failed SSH password attempts by username and ranks the results.

Ranks failed SSH password attempts by username.

```bash
grep 'sshd' "$AUTH" | sed -nE 's/.*Failed password for (invalid user )?[^ ]+ from ([^ ]+) port .*/\2/p' | sort | uniq -c | sort -nr
```

**What it does:** Counts failed SSH password attempts by source IP and ranks the results.

Ranks the same events by source IP. Don’t count a separate `Invalid user` message as a second attempt.

**Figure 3.** A synthetic SSH log ranks failed password attempts by username and source IP.

![A synthetic SSH log ranks failed password attempts by username and source IP.](screenshots/03_failed_ssh_counts.png)

## Step 4: Correlate Linux Audit records

**What is Linux Audit?** Linux Audit records selected security-related activity on a Linux system. For example, an audit record may show that a program was denied permission to access a file. The recorded events depend on the logging configuration.

```bash
AUDIT=./audit.log
```

**What it does:** Points the next commands at your working copy of the audit log.

```bash
grep -nE 'success=no.*exit=-(13|1)( |$)|type=USER_CMD.*res=(failed|no)' "$AUDIT"
```

**What it does:** Finds audit records marked as failed or showing permission errors.

Finds permission-related failures to review. Check the syscall: a process can start successfully and still be denied access to a file.

**Figure 4.** A synthetic audit event links a permission-denied operation to its target file.

![A synthetic audit event links a permission-denied operation to its target file.](screenshots/04_audit_permission_denied.png)

```bash
grep -nF 'whoami' "$AUDIT"
```

**What it does:** Finds audit log lines mentioning `whoami`.

Finds candidate records for a command. Make sure the result is the command's execution, not another command that merely mentions it.

```bash
grep -F 'audit(REPLACE_WITH_TIMESTAMP:SERIAL)' "$AUDIT"
```

**What it does:** Finds all records with the same audit timestamp and serial, grouping one event.

Pulls together records from the same audit event on the same host. If installed, `ausearch -if "$AUDIT" -a 1234 -i` can interpret records; replace `1234` with the actual serial and corroborate decoded identities on the evidence system.

- `SYSCALL` describes the operation and outcome; `EXECVE` shows the launch arguments; `PATH` names affected files; `CWD` gives the working directory; `USER_CMD` may show a sudo command.
- `AUID` is the original audit login identity, `UID` is the process’s real user ID, and `EUID` is the effective identity.
- A command line naming an output file does not prove it was created. Look for a separate successful file operation and a `PATH` record such as `nametype=CREATE`; correlate host, process ID, and time.

**Figure 5.** A synthetic audit event shows the difference between the original login ID (AUID) and the process user ID (UID).

![A synthetic audit event shows the difference between the original login ID (AUID) and the process user ID (UID).](screenshots/05_audit_auid_uid.png)

## Step 5: Review boot and kernel history

**What is boot history?** Boot history records when a computer started and related system events. For example, an analyst can review retained boot records to understand whether a restart coincided with an alert.

```bash
journalctl --list-boots
```

**What it does:** Lists the boots still available in the system journal.

Lists retained boots. Use `journalctl -b --utc` for the current boot or `journalctl -k -b --utc` for its kernel messages. `dmesg` reads the live kernel buffer; it is not a complete history.

**Figure 6.** Kali’s systemd journal shows two boot sessions on December 19, 2026 (HST). Boot IDs are redacted.

![Kali’s systemd journal shows two boot sessions on December 19, 2026 (HST). Boot IDs are redacted.](screenshots/06_kali_boots_2026-12-19.png)

## Step 6: Inspect files without running them

**What is file metadata?** File metadata is information about a file, such as its size, permissions and recorded dates. For example, an analyst can examine when a file was modified without running it. Dates alone do not prove malicious activity.

```bash
stat -- ./evidence-file
```

**What it does:** Shows file metadata, including permissions, ownership, and timestamps.

`Access` is last access, `Modify` is last content modification, `Change` is the last inode status change, and `Birth` is creation time if recorded.

```bash
file -- ./evidence-file
```

**What it does:** Identifies the file format without executing it.

Identifies the likely file type.

```bash
strings -a -- ./evidence-file | head -n 30
```

**What it does:** Shows the first 30 readable text fragments without executing the file.

Shows printable strings for triage. A string alone does not establish behavior. Keep output private; it may contain secrets.

```bash
find /home -type f -perm -4000 -print
```

**What it does:** Lists regular files under `/home` with the set-user-ID bit enabled.

Lists regular files with the SUID bit set.

```bash
find /home -type f -perm -2000 -print
```

**What it does:** Lists regular files under `/home` with the set-group-ID bit enabled.

Lists regular files with the SGID bit set. These are inventory checks only. Record any permission errors as coverage gaps.

## Step 7: Capture or review authorized network traffic

**What is a PCAP?** A PCAP (packet capture) is a saved record of network communications. For example, a local training capture can show a request to a harmless local web server. Only the recorded traffic can be assessed.

```bash
ip -br link
```

**What it does:** Lists network interface names so you can choose the authorized capture interface.

Lists interfaces. Replace `LAB_IFACE` with the authorized lab interface. The address below is a documentation placeholder; substitute an authorized lab address only.

```bash
sudo tcpdump -nn -i LAB_IFACE -c 100 -w lab-capture.pcap 'host 192.0.2.10'
```

**What it does:** Saves up to 100 packets matching the example host filter to a capture file. Replace the interface placeholder first.

Writes up to 100 matching packets; use Ctrl+C if the capture is idle. `host` matches either direction; `dst host` matches the destination only. Don’t generate traffic to an indicator just to get a capture.

```bash
tcpdump -nn -r lab-capture.pcap
```

**What it does:** Displays packets from the saved capture without performing name lookups.

Reads the saved capture without creating network traffic.

```bash
ngrep -I lab-capture.pcap -W byline 'TRAINING_MARKER'
```

**What it does:** Searches the saved capture for the training marker.

Searches packet payloads for a harmless marker. It does not decrypt HTTPS. Keep captures private.

### Loopback practice: Troubleshoot an HTTP 404

A 404 from `127.0.0.1:8765` means the local HTTP server answered, but it did not find the requested file under its serving directory. In a second terminal, start the server **from the lab folder**, or give `--directory` the absolute path to `fixture`. Confirm that `training-note.txt` exists in that folder before retrying.

**Figure 7.** The curl request reached the local server, which returned HTTP 404 for the missing training note.

![The curl request reached the local server, which returned HTTP 404 for the missing training note.](screenshots/07_curl_http_404.png)

**Figure 8.** The Python server log confirms that the loopback request received HTTP 404.

![The Python server log confirms that the loopback request received HTTP 404.](screenshots/08_http_server_404_log.png)

### Loopback practice: Start the capture

Use `lo` to capture only local traffic. The screenshot confirms tcpdump began listening; it does not show a saved packet count or a successful PCAP readback. After generating the local test request, stop the capture and verify the saved file with `sudo tcpdump -nn -r demo-loopback.pcap`.

**Figure 9.** tcpdump started listening on the Kali loopback interface for traffic on TCP port 8765.

![tcpdump started listening on the Kali loopback interface for traffic on TCP port 8765.](screenshots/09_tcpdump_loopback_listening.png)

Continue to [Step 8 for the disk image and checksum screenshots](#step-8-verify-a-working-image-and-review-it-in-autopsy).

## Step 8: Verify a working image and review it in Autopsy

**What is a forensic image?** A forensic image is a file representing the contents and organization of a storage device or volume. For example, an analyst can examine a copy of a USB drive instead of repeatedly accessing the original device. The practice image in this guide was deliberately created for training.

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file. For example, an analyst can compare a file's fingerprint before and after examining it. Matching fingerprints provide strong evidence that its contents have not changed.

**What is Autopsy?** Autopsy is a forensic tool that helps an analyst view files and their information inside a storage image. For example, it can display a saved document and its recorded file details without opening the original drive directly.

Use a **known synthetic raw image** for this exercise. This does not acquire a live disk. Keep originals and case output separate.

### Create a synthetic source image if you don’t have one

A missing `training-source.img` means `dd` has no input to copy. Create a harmless note in a fresh lab folder, then put it in a synthetic Ext2 image.

```bash
mkdir -p disk-fixture
printf '%s\n' 'DFIR training evidence: review complete.' > disk-fixture/training-note.txt
```

**What it does:** Creates a fixture folder and writes the known text note into it.

**Figure 10.** Create a harmless text file to find later in Autopsy.

![Create a harmless text file to find later in Autopsy.](screenshots/10_create_training_note.png)

```bash
(set -C; : > training-source.img) &&
truncate -s 16M training-source.img &&
mkfs.ext2 -F -d disk-fixture training-source.img
```

**What it does:** Creates a new 16 MiB image without overwriting one, then builds an Ext2 filesystem containing the note.

The first command stops the sequence if the image already exists. This formats only the new practice file. Never substitute a `/dev/…` path.

**Figure 11.** Build a 16 MiB Ext2 practice image containing the note.

![Build a 16 MiB Ext2 practice image containing the note.](screenshots/11_create_ext2_source_image.png)

### Copy and verify the image

```bash
dd if=training-source.img of=training-working.img bs=4M status=progress conv=excl
```

**What it does:** Makes a working copy and fails rather than overwriting one that already exists.

`if` is input and `of` is output. `conv=excl` prevents overwriting an existing output file.

**Figure 12.** Use dd to copy the source image to a separate 16 MiB working file.

![Use dd to copy the source image to a separate 16 MiB working file.](screenshots/12_copy_training_image_dd.png)

```bash
sha256sum -- training-source.img training-working.img
```

**What it does:** Prints the checksums of both images so you can compare them before examination.

Confirm both SHA-256 checksums match before analysis, then recheck the working copy after examination. Label raw images `.img`, not `.iso`.

**Figure 13.** Matching SHA-256 values verify the source and working copy match before analysis. This screenshot does not show a post-review check.

![Matching SHA-256 values verify the source and working copy match before analysis. This screenshot does not show a post-review check.](screenshots/13_verify_matching_sha256.png)

```bash
autopsy
```

**What it does:** Starts the local Autopsy interface for reviewing the practice image.

On Kali, the packaged legacy Autopsy browser interface can be opened at the local URL printed by the command. Create **New Case → Add Host → Add Image**, select the verified working copy, and choose **Analyze**. In newer desktop Autopsy, use **New Case → Add Data Source → Disk Image or VM File**. Review metadata and run a harmless keyword search without executing evidence. Write findings to the case folder, not the image.

## Step 9: Record your findings and close out

**How to read the results:** What was found describes the available evidence. What it means explains what that evidence supports and what remains uncertain.

1. Record the evidence source, host, time zone, and commands used.
2. State what you verified and what the logs or checks did not establish. If you examined an image, record the final SHA-256 comparison.
3. Keep originals private. Publish only sanitized screenshots and summaries.

**Training recap:** Practiced distinguishing public-key SSH access from failed password attempts, ranking failures by username and IP, reading Linux Audit permission errors, and separating original login identity from process identity. Used `stat` to identify a file’s modification date, pivoted from an address in a script to an accepted SSH record, and inventoried SUID and SGID without running the files. Observed a command launch that named an output file; successful creation was not verified from that record. The Autopsy section is a reference workflow, not a claim that a new image was acquired in this exercise.

## References

[Red Hat: Linux Audit records](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/security_hardening/understanding-audit-log-files_auditing-the-system) · [systemd: journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl) · [ngrep manual](https://github.com/jpr5/ngrep/blob/master/ngrep.8) · [GNU dd](https://www.gnu.org/software/coreutils/manual/html_node/dd-invocation.html) · [Kali Autopsy package](https://www.kali.org/tools/autopsy/)
