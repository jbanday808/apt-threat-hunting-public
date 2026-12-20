# Linux Forensics Cheat Sheet

[Digital Forensics index](../README.md) · [Synthetic Linux disk lab](../linux-dfir-cron/README.md)

A beginner reference for reviewing Linux logs, inspecting files, and examining a disk image. Use authorized systems and verified copies. This is a training recap, not a production incident report.

## 1. Know where to look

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

## 2. Identify the host and time

```bash
uname -r
```

Prints the running kernel release. Use `uname -a` for a broader system summary.

```bash
date -u
```

Records the current UTC time. Note the source timezone before aligning logs.

```bash
journalctl --list-boots
```

Lists retained boots. Use `journalctl -b --utc` for the current boot or `journalctl -k -b --utc` for its kernel messages. `dmesg` reads the live kernel buffer; it is not a complete history.

## 3. Review SSH and sessions

Set `AUTH` to the path of an authorized log copy. Use `last -f ./wtmp` and `lastb -f ./btmp` to read local copies of the binary records, if the installed tools support them.

```bash
AUTH=./auth.log
```

```bash
grep -nE 'sshd.*Accepted ' "$AUTH"
```

Lists successful SSH authentication. `Accepted publickey` means the account used a key.

```bash
grep -nE 'session opened|session closed' "$AUTH"
```

Shows recorded session starts and ends; check the service name before calling them SSH sessions.

```bash
grep 'sshd' "$AUTH" | sed -nE 's/.*Failed password for (invalid user )?([^ ]+) from [^ ]+ port .*/\2/p' | sort | uniq -c | sort -nr
```

Ranks failed SSH password attempts by username.

```bash
grep 'sshd' "$AUTH" | sed -nE 's/.*Failed password for (invalid user )?[^ ]+ from ([^ ]+) port .*/\2/p' | sort | uniq -c | sort -nr
```

Ranks the same events by source IP. Don’t count a separate `Invalid user` message as a second attempt.

## 4. Correlate Linux Audit records

```bash
AUDIT=./audit.log
```

```bash
grep -nE 'success=no.*exit=-(13|1)( |$)|type=USER_CMD.*res=(failed|no)' "$AUDIT"
```

Finds permission-related failures to review. Check the syscall: a process can start successfully and still be denied access to a file.

```bash
grep -nF 'whoami' "$AUDIT"
```

Finds candidate records for a command. Make sure the result is the command's execution, not another command that merely mentions it.

```bash
grep -F 'audit(REPLACE_WITH_TIMESTAMP:SERIAL)' "$AUDIT"
```

Pulls together records from the same audit event on the same host. If installed, `ausearch -if "$AUDIT" -a 1234 -i` can interpret records; replace `1234` with the actual serial and corroborate decoded identities on the evidence system.

- `SYSCALL` describes the operation and outcome; `EXECVE` shows the launch arguments; `PATH` names affected files; `CWD` gives the working directory; `USER_CMD` may show a sudo command.
- `AUID` is the original audit login identity, `UID` is the process’s real user ID, and `EUID` is the effective identity.
- A command line naming an output file does not prove it was created. Look for a separate successful file operation and a `PATH` record such as `nametype=CREATE`; correlate host, process ID, and time.

## 5. Inspect a file without running it

```bash
stat -- ./evidence-file
```

`Access` is last access, `Modify` is last content modification, `Change` is the last inode status change, and `Birth` is creation time if recorded.

```bash
file -- ./evidence-file
```

Identifies the likely file type.

```bash
strings -a -- ./evidence-file | head -n 30
```

Shows printable strings for triage. A string alone does not establish behavior. Keep output private; it may contain secrets.

```bash
find /home -type f -perm -4000 -print
```

Lists regular files with the SUID bit set.

```bash
find /home -type f -perm -2000 -print
```

Lists regular files with the SGID bit set. These are inventory checks only. Record any permission errors as coverage gaps.

## 6. Capture or review authorized traffic

```bash
ip -br link
```

Lists interfaces. Replace `LAB_IFACE` with the authorized lab interface. The address below is a documentation placeholder; substitute an authorized lab address only.

```bash
sudo tcpdump -nn -i LAB_IFACE -c 100 -w lab-capture.pcap 'host 192.0.2.10'
```

Writes up to 100 matching packets; use Ctrl+C if the capture is idle. `host` matches either direction; `dst host` matches the destination only. Don’t generate traffic to an indicator just to get a capture.

```bash
tcpdump -nn -r lab-capture.pcap
```

Reads the saved capture without creating network traffic.

```bash
ngrep -I lab-capture.pcap -W byline 'TRAINING_MARKER'
```

Searches packet payloads for a harmless marker. It does not decrypt HTTPS. Keep captures private.

## 7. Verify a working image and review it in Autopsy

Use a **known synthetic raw image** for this exercise. The example copies an image file you already have; it does not acquire a live disk. Keep originals and case output separate.

```bash
dd if=training-source.img of=training-working.img bs=4M status=progress conv=excl
```

`if` is input and `of` is output. `conv=excl` prevents overwriting an existing output file.

```bash
sha256sum -- training-source.img training-working.img
```

Confirm both SHA-256 checksums match before analysis, then recheck the working copy after examination. Label raw images `.img`, not `.iso`.

```bash
autopsy
```

On Kali, the packaged legacy Autopsy browser interface can be opened at the local URL printed by the command. Create **New Case → Add Host → Add Image**, select the verified working copy, and choose **Analyze**. In newer desktop Autopsy, use **New Case → Add Data Source → Disk Image or VM File**. Review metadata and run a harmless keyword search without executing evidence. Write findings to the case folder, not the image.

## Training recap

Practiced distinguishing public-key SSH access from failed password attempts, ranking failures by username and IP, reading Linux Audit permission errors, and separating original login identity from process identity. Used `stat` to identify a file’s modification date, pivoted from an address in a script to an accepted SSH record, and inventoried SUID and SGID without running the files. Observed a command launch that named an output file; successful creation was not verified from that record. The Autopsy section is a reference workflow, not a claim that a new image was acquired in this exercise.

## References

[Red Hat: Linux Audit records](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/security_hardening/understanding-audit-log-files_auditing-the-system) · [systemd: journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl) · [ngrep manual](https://github.com/jpr5/ngrep/blob/master/ngrep.8) · [GNU dd](https://www.gnu.org/software/coreutils/manual/html_node/dd-invocation.html) · [Kali Autopsy package](https://www.kali.org/tools/autopsy/)
