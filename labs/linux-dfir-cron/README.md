# Linux Forensic Imaging and Cron Investigation

This beginner lab shows how to make and verify a forensic working copy, extract four files with The Sleuth Kit, and trace an alert back to a recorded sign-in and file change. It records a completed Kali workflow on **synthetic evidence**. It is separate from the APT29 hunt and is not a production incident.

**Question:** Did the unfamiliar scheduled job only exist on disk, or did it also run? What can the available records prove about its authorization?

**Result:** The acquired image matched the source. The working image later returned `OK` against its recorded SHA-256. The supplied records show that `sync-check` ran, but the available change record approves only the separate `approved-health` job. No compromise was established.

## Before you start

- Allow about 30–40 minutes and use an authorized Kali VM. Start `bash` and keep the same terminal open.
- Run the blocks in order. Commands create a **regular 64 MiB image file** inside a new case folder, not a copy of a host disk. Allow room for the source, evidence, and working images.
- The sample cron definitions point at the harmless `/usr/bin/true`. They are only data inside the fixture. Do not write them to the operating system’s real cron directories or install a job.
- Tools used: `mkfs.ext4` builds the ext4 fixture, `dd` copies its bytes, `sha256sum` checks integrity, and The Sleuth Kit’s `fls` and `icat` list and extract artifacts without mounting the image.

## Step 1: Prepare a fresh workspace

Run **one block at a time**. A blank prompt usually means the command finished without printing anything. If a checkpoint does not match, stop and resolve it before continuing. Never type the shell prompt itself.

### 1A. Start Bash

```bash
bash
```

A new prompt appears. Keep working in this same terminal so Bash remembers the case folder and the extraction function.

### 1B. Create a fresh case folder

```bash
case_dir=$(mktemp -d "$HOME/linux-dfir-cron.XXXXXX")
```

No output is normal. Bash saves the new folder’s path in `case_dir`. An old case folder with a different name is left untouched.

### 1C. Enter the new folder

```bash
cd "$case_dir"
```

Your prompt may show the new folder name. If `cd` reports an error, stop before creating any files.

### 1D. Check where you are

```bash
pwd
```

Expect a path under your home directory ending in `linux-dfir-cron.` plus random characters. Stop if you are not in the new case.

### 1E. Keep new files private

```bash
umask 077
```

No output is normal. New files and folders created from this shell will be private by default.

### 1F. Use UTC for the session

```bash
export TZ=UTC
```

No output is normal. UTC gives you a common time reference for the case.

### 1G. Create the case subfolders

```bash
mkdir -p fixture/etc/cron.d fixture/var/log/lab source evidence working extracted reports
```

`fixture` holds the sample input. `source`, `evidence`, and `working` keep the three images separate. `extracted` holds recovered copies, and `reports` holds verification notes.

### 1H. Check the required tools

```bash
command -v mkfs.ext4 dd sha256sum fls icat
```

Expect five paths. If `fls`, `icat`, or `mkfs.ext4` is missing, run the two install commands below, one at a time, on your authorized Kali VM. Then rerun the check.

```bash
sudo apt update
```

Run this only after the package list refreshes:

```bash
sudo apt install sleuthkit e2fsprogs
```

The lab commands below do not need `sudo`.

## Step 2: Build the practice evidence

A **fixture** is a set of practice files with known contents. Both entries below go into `fixture/etc/cron.d`, a folder inside the case. They never go into Kali’s real `/etc/cron.d` and are not run.

### 2A. Write the approved comparison job

```bash
printf '0 * * * * root /usr/bin/true\n' > fixture/etc/cron.d/approved-health
```

No output is normal. This is the job that will match the approved ticket.

### 2B. Write the job being investigated

```bash
printf '*/5 * * * * root /usr/bin/true\n' > fixture/etc/cron.d/sync-check
```

No output is normal. This file is the lead the exercise asks you to examine.

### 2C. Write the simulated event log

```bash
cat > fixture/var/log/lab/events.csv <<'EOF'
utc,host,event,account,job,detail
2026-12-14T11:00:00Z,linux-lab-01,process_start,root,approved-health,parent=cron command=/usr/bin/true
2026-12-14T11:58:00Z,linux-lab-01,login_success,svc-maint,,session=81 method=ssh
2026-12-14T12:04:00Z,linux-lab-01,file_write,svc-maint,sync-check,session=81 path=/etc/cron.d/sync-check
2026-12-14T12:05:00Z,linux-lab-01,process_start,root,sync-check,parent=cron command=/usr/bin/true
2026-12-14T12:05:07Z,linux-lab-01,soc_alert,,sync-check,alert_id=SOC-017
EOF
```

Paste the entire block through `EOF`, on a line by itself. This is one command with a multiline input, not multiple shell commands. The log records a sign-in, file change, process start, alert, and an approved comparison run.

### 2D. Write the change log

```bash
cat > fixture/var/log/lab/changes.csv <<'EOF'
ticket,host,job,status
CHG-0042,linux-lab-01,approved-health,approved
EOF
```

Paste through `EOF`. The only ticket in this exercise, `CHG-0042`, is for `approved-health`.

### 2E. Create an empty image file

```bash
(set -o noclobber; : > source/linux-lab.ext4)
```

This creates a zero-byte regular file and refuses to overwrite an existing one. If it already exists, stop; use a new case folder rather than reformatting old evidence.

### 2F. Set the image size

```bash
truncate -s 64M source/linux-lab.ext4
```

The file now has a logical size of 64 MiB. Use the exact relative file path shown, never a physical drive or a path under `/dev`.

### 2G. Put the fixture into the image

```bash
mkfs.ext4 -q -F -d fixture source/linux-lab.ext4
```

This formats the file just created as ext4 and copies the fixture into it. It is quiet on success. The exercise image contains a single filesystem, not a complete drive with a partition table.

## Step 3: Acquire and verify the image

Here the source is the image file you just built. `if=` names the input; `of=` names the output. **Read both paths before pressing Enter.** `dd` can overwrite its output. Use a fresh case and never point it at a live device for this lab.

### 3A. Acquire a copy

```bash
dd if=source/linux-lab.ext4 of=evidence/EVID-001.ext4 bs=4M status=progress
```

Expect a copy summary for 67,108,864 bytes. `bs=4M` is the amount `dd` reads or writes per block, not the image size.

### 3B. Hash the source and evidence copy

```bash
sha256sum source/linux-lab.ext4 evidence/EVID-001.ext4 | tee reports/acquisition-hashes.txt
```

The two 64-character fingerprints must match. `tee` displays them and saves the same output. Stop if the hashes differ.

### 3C. Compare the copies byte for byte

```bash
cmp -s source/linux-lab.ext4 evidence/EVID-001.ext4 && echo "Acquired image matches the source byte for byte"
```

Expect the match message. If it does not appear, stop and check the files.

### 3D. Make a separate working copy

```bash
cp -- evidence/EVID-001.ext4 working/EVID-001.ext4
```

No output is normal. Analyze this working copy, not the evidence copy.

### 3E. Record the working-copy hash

```bash
sha256sum working/EVID-001.ext4 | tee reports/working-before.sha256
```

Compare the displayed fingerprint with both values in Step 3B. All three must match.

### 3F. Remove write permission from both copies

```bash
chmod a-w evidence/EVID-001.ext4 working/EVID-001.ext4
```

No output is normal. This is an accidental-write safeguard, not a hardware write blocker. In a real case, also document the authorization, evidence ID, examiner, UTC time, source, destination, tools, and hashes.

## Step 4: Find and extract artifacts without mounting the image

### 4A. List the files in the image

```bash
fls -u -r -p working/EVID-001.ext4 > reports/file-list.txt
```

No terminal output is normal: `>` sent the listing to a report file. `-u` lists allocated entries, `-r` includes subdirectories, and `-p` prints full paths within the image.

### 4B. Find the four paths for this case

```bash
grep -E 'etc/cron.d/(sync-check|approved-health)$|var/log/lab/(events|changes)\.csv$' reports/file-list.txt
```

Expect two cron paths and two CSV paths. The number immediately before each colon is an **inode**, the filesystem’s identifier for a file. Don’t copy an inode number from a screenshot; your image can assign different numbers.

### 4C. Define the extraction helper

```bash
extract() {
  local inode
  inode=$(awk -v path="$1" '$3 == path {sub(/:$/, "", $2); print $2; exit}' \
    reports/file-list.txt)
  if [[ ! $inode =~ ^[0-9]+$ ]]; then
    printf 'File not found in image: %s\n' "$1" >&2
    return 1
  fi
  icat working/EVID-001.ext4 "$inode" > "extracted/$2"
}
```

Paste the complete block through the closing `}`. This only defines `extract`. Later calls look up the inode from your own listing and use `icat` to copy the contents out of the image. They do not open or run the files.

### 4D. Extract the investigated job

```bash
extract etc/cron.d/sync-check sync-check
```

No output is normal. The second name is the filename that will appear under `extracted`.

### 4E. Extract the approved comparison job

```bash
extract etc/cron.d/approved-health approved-health
```

No output is normal. This is the comparison file, not another alert.

### 4F. Extract the event log

```bash
extract var/log/lab/events.csv events.csv
```

No output is normal. This file contains the simulated timeline.

### 4G. Extract the change log

```bash
extract var/log/lab/changes.csv changes.csv
```

No output is normal. If the file is missing, check the exact path in Step 4B; it includes `/lab/`.

### 4H. List the four extracted files

```bash
ls -lh extracted
```

Expect four nonempty files: `approved-health`, `changes.csv`, `events.csv`, and `sync-check`. Stop here if any file is missing or zero bytes.

### 4I. Record their hashes

```bash
(cd extracted && sha256sum -- approved-health changes.csv events.csv sync-check) > reports/artifact-hashes.txt
```

No output is normal. The parentheses temporarily enter `extracted` just for this command, so your terminal stays in the case root. The report stores the hashes of the extracted copies.

This lab used The Sleuth Kit, not Velociraptor, FTK Imager, or KAPE. [Sleuth Kit: fls](https://www.sleuthkit.org/sleuthkit/man/fls.html) · [icat](https://www.sleuthkit.org/sleuthkit/man/icat.html)

## Step 5: Verify the evidence and reconstruct the timeline

### 5A. Check the extracted-file hashes

```bash
(cd extracted && sha256sum -c ../reports/artifact-hashes.txt)
```

Expect four `OK` lines. This confirms the files still match the fingerprints recorded after extraction.

### 5B. Read the job definitions

```bash
cat extracted/sync-check extracted/approved-health
```

You should see two cron definitions. A definition only shows what was configured. It does not show that a job ran.

### 5C. Pull the alert and related events

```bash
grep -nE 'SOC-017|sync-check|session=81' extracted/events.csv
```

`grep` filters lines and `-n` shows their source line numbers. Find alert `SOC-017` and work backward through the process start, file write, and sign-in.

### 5D. Check the list of approved changes

```bash
cat extracted/changes.csv
```

Expect `CHG-0042` for `approved-health`. A missing record for `sync-check` means authorization is unverified in this dataset, not necessarily that approval never existed.

### 5E. Confirm the working image did not change

```bash
sha256sum -c reports/working-before.sha256
```

Expect `working/EVID-001.ext4: OK`. If it fails, stop and investigate the integrity mismatch before relying on the working copy.

| UTC | Evidence | What it supports |
|---|---|---|
| 11:58 | Sign-in, session 81 | The `svc-maint` account opened an SSH session. This doesn’t identify the person behind it. |
| 12:04 | File-write event, same session 81 | The session wrote the `sync-check` job. The shared session ID is stronger evidence than timestamps alone. |
| 12:05 | Process-start event, parent `cron`, job `sync-check` | The supplied telemetry shows the job ran as `root`. The file by itself only shows configuration. |
| 12:05:07 | Alert SOC-017 | The alert prompted the investigation; it wasn’t the first event. |

**Control:** `approved-health` also ran as root but matched change ticket `CHG-0042`. A privileged scheduled job isn’t automatically malicious. **Finding:** `sync-check` ran in the simulated records and had no matching approval in the supplied change log. The command was harmless in the fixture. No malware, stolen credentials, initial compromise, or broader impact was established. The image’s file timestamps reflect when you built the fixture; use the CSV’s UTC event times for the simulated incident timeline.

## Step 6: Make the watch decision and write the handoff

Use **Alert → Evidence → Verdict → Action** and save the final note in `reports/`:

- **Alert:** SOC-017 flagged a new scheduled job on `linux-lab-01`.
- **Evidence:** The verified image held the job definition. The supplied sign-in and file-write records shared session 81, and the process record showed cron launching the job. The approved control matched a change ticket; `sync-check` did not.
- **Verdict:** Execution verified **in the supplied lab records**. Authorization is unresolved. No confirmed compromise.
- **Action:** Ask the Linux owner to verify the change and session. Have the incoming analyst check other hosts for the same job and document the result in the ticket. If real evidence showed unauthorized execution or active harm, escalate and coordinate containment under the watch playbook. Don’t label this CAT 7 or confirmed attacker persistence based on an unfamiliar job alone.

For an ATT&CK follow-up, **T1053.003, Cron** describes adversary misuse of the scheduler. It’s relevant to the hypothesis, not proof of an attack in this exercise. The workflow follows NIST’s forensic sequence: collection, examination, analysis, and reporting. [MITRE ATT&CK: Cron](https://attack.mitre.org/techniques/T1053/003/) · [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)

## Step 7: Close out the lab

Make sure `extracted` has **four nonempty files**, the image verification reports **`OK`**, and your notes separate the approved control from the **unverified** `sync-check` job. Save the timeline and handoff in `reports/`. The best next investigative step is to check the change system and ask the Linux owner whether session 81 and the job were expected. Don't treat a missing ticket in a limited export as proof a change was unauthorized.

**Optional folder rename.** The original run started in a temporary folder before being renamed. A clean run can keep the name printed in Step 1. If you want to use `~/linux-dfir-cron`, wait for any collection or file operation to finish and run this in the same shell:

```bash
if [[ -n ${case_dir:-} && -d "$case_dir/extracted" && ! -e "$HOME/linux-dfir-cron" ]]; then
  mv -T -- "$case_dir" "$HOME/linux-dfir-cron" &&
    case_dir="$HOME/linux-dfir-cron" &&
    cd "$case_dir" && pwd
else
  printf '%s\n' 'Keep the current folder: original missing or destination already in use.'
fi
```

Because the hash manifest uses a relative path, run the verification from the new case root after moving it. The screenshots show the original temporary name and the renamed workspace; the instructions use a neutral name throughout.

## Screenshots from the lab

### Figure 1: Case setup and tool check

![Case setup and tool check](assets/01_case_setup.png)

The analyst created a private case workspace, used UTC, and confirmed that the imaging and extraction tools were available.

### Figure 2: Synthetic records and source image

![Synthetic records and source image](assets/02_fixture_and_ext4_image.png)

Two harmless jobs, a sample event timeline, and one change ticket were written under the fixture directory and packaged in a 64 MiB ext4 image file.

### Figure 3: Image acquisition and hash comparison

![Image acquisition and hash comparison](assets/03_acquisition_and_sha256.png)

The source, evidence, and working images had the same SHA-256. The byte comparison also reported a match.

### Figure 4: Finding artifacts by path and inode

![Finding artifacts by path and inode](assets/04_filesystem_listing.png)

The filesystem listing identifies both job files and both CSVs without mounting the image. Inode numbers can differ on a fresh build.

### Figure 5: Targeted extraction with icat

![Targeted extraction with icat](assets/05_artifact_extraction.png)

The extraction function reads each selected file by inode and writes it into the case’s extracted folder. It does not execute the contents.

### Figure 6: Initial timeline and integrity check

![Initial timeline and integrity check](assets/06_timeline_and_integrity_check.png)

The event records connect the job write to session 81 and show a separate process start; the image hash still verifies.

### Figure 7: Renaming the case folder

![Renaming the case folder](assets/07_neutral_case_directory.png)

The temporary lab directory was renamed to linux-dfir-cron. This did not change the stored image or its relative manifest paths.

### Figure 8: Checking artifact presence

![Checking artifact presence](assets/08_verify_extracted_artifacts.png)

All four extracted files are listed and the working-image hash check returns OK.

### Figure 9: Final evidence review

![Final evidence review](assets/09_final_evidence_review.png)

The final check shows four nonempty files, a verified image, the approved control in the change log, and the simulated timeline for sync-check.

## References

- [NIST SP 800-86: Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final)
- [The Sleuth Kit: fls](https://www.sleuthkit.org/sleuthkit/man/fls.html) and [icat](https://www.sleuthkit.org/sleuthkit/man/icat.html)
- [GNU Coreutils: dd](https://www.gnu.org/software/coreutils/manual/html_node/dd-invocation.html) and [SHA-2 checksums](https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html)
- [MITRE ATT&CK T1053.003: Cron](https://attack.mitre.org/techniques/T1053/003/)
