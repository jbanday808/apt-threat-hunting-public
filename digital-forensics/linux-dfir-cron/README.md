# Linux Forensic Imaging and Cron Investigation

## Case overview

- **Goal:** Recover files from a verified practice image and determine whether a scheduled job ran and was authorized.
- **Setup:** Kali, The Sleuth Kit, a synthetic ext4 image, and simulated authentication, job, and change records.
- **What you did:** [Build the evidence in Step 1](#step-1-prepare-a-fresh-workspace), verify the working copy, and reconstruct the timeline.
- **What you found:** The image verified. Records show `sync-check` ran, but the change record only approved `approved-health`. [Incident report](../../incident-response/linux-dfir-cron/incident-report.md)
- **What you’d do differently:** Look for an owner or approval record for the exact job before deciding whether the activity was unauthorized.

This beginner lab shows how to make and verify a forensic working copy, extract four files with The Sleuth Kit, and trace an alert back to a recorded sign-in and file change. It records a completed Kali workflow on **synthetic evidence**. It is separate from the APT29 hunt and is not a production incident.

**Question:** Did the unfamiliar scheduled job only exist on disk, or did it also run? What can the available records prove about its authorization?

**Result:** The acquired image matched the source. The working image later returned `OK` against its recorded SHA-256. The supplied records show that `sync-check` ran, but the available change record approves only the separate `approved-health` job. No compromise was established.

**Training case:** [Incident report and CAT 0 disposition](../../incident-response/linux-dfir-cron/incident-report.md).

## The digital forensics process

**What is digital forensics?** Digital forensics is the process of collecting, protecting and examining evidence from computers to understand what happened. For example, an analyst can examine a saved log or a copy of a disk to identify relevant activity without changing the original.

Use the seven steps below as a checklist for a real investigation. [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) groups the core work into collection, examination, analysis, and reporting. The seven-step version separates the decisions about authority, evidence sources, and preservation that come before examination. The Kali walkthrough below uses a practice image and simulated records, not a live system.

1. **Preparation: Get authority and set the scope.** Confirm written authorization under the applicable policy, legal process, or warrant before accessing a system. Agree on which systems, accounts, and dates are in scope, who can authorize response actions, and where evidence will be stored. Prepare validated imaging tools, write blockers where appropriate, and secure storage.
2. **Identification: Find likely evidence sources.** List relevant computers, phones, servers, cloud accounts, network logs, and removable drives. Note which records might disappear first. Assign an evidence ID and start a **chain of custody** record: what was collected, who handled it, when in UTC, and where it went.
3. **Preservation: Protect the original.** Follow the incident response plan to limit changes or remote wiping. Coordinate any decision to disconnect or power down a device with the response lead: shutdown can lose memory and access to decrypted data. Secure the original, restrict access, and document any changes the collection itself causes.
4. **Acquisition: Make and verify a copy.** When appropriate and authorized, use a validated imaging tool and a write blocker to make a bit-for-bit copy of storage. Some sources, such as a cloud audit log, call for a targeted export instead. Record the tool and version, method, evidence ID, and SHA-256 hash. For a raw copy like this lab's, compare its hash with the source. Store the original securely and examine a separate working copy.
5. **Examination: Pull out relevant artifacts.** Use the working copy to find relevant files, logs, and file details such as timestamps. Look for hidden or deleted data if it matters and your tools support it. In this lab, `fls` lists files and `icat` extracts four allocated files without mounting the image; the lab does not recover deleted files.
6. **Analysis: Decide what the evidence supports.** Build a UTC timeline and link records using shared IDs, not just close timestamps. In the lab, session 81 connects the sign-in to the job write. A separate process record shows the job ran. Neither record identifies the person behind the account or proves compromise.
7. **Reporting and presentation: Explain the findings and gaps.** Record the evidence IDs, tools, commands, timeline, limitations, and next action so another examiner can repeat the work. Use plain language for leadership and, where applicable, legal teams or courts. The lab ends with a watch handoff that separates the alert, evidence, verdict, and action.

**Further reading:** [SWGDE: Best practices for forensic acquisition](https://www.swgde.org/documents/published-complete-listing/17-f-002-2-1/) · [The Open University: The digital forensic process](https://www.open.edu/openlearn/science-maths-technology/digital-forensics/content-section-4.1) · [Champlain College: Digital forensics overview](https://www.champlain.edu/blog/stories/what-is-digital-forensics/).

## Tools and software used

| Tool | What it does | How it was used in the investigation |
|---|---|---|
| Kali Linux / Bash | Provide the Linux command-line environment. | Prepared and examined the synthetic evidence. |
| Ext4 filesystem tools / dd | Create or copy a storage image. | Constructed the training image and acquired a copy. |
| SHA-256 / cmp | Verify fingerprints and compare file contents. | Confirmed the image and working evidence matched. |
| The Sleuth Kit (fls, icat) | Locate and extract files inside an image. | Recovered four investigation artifacts. |
| grep / cat | Search and display text records. | Reviewed the simulated login, scheduled job and change approval records. |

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

**What it does:** Starts Bash so the examples use the expected shell.

A new prompt appears. Keep working in this same terminal so Bash remembers the case folder and the extraction function.

### 1B. Create a fresh case folder

```bash
case_dir=$(mktemp -d "$HOME/linux-dfir-cron.XXXXXX")
```

**What it does:** Creates a fresh case folder and saves its path.

No output is normal. Bash saves the new folder’s path in `case_dir`. An old case folder with a different name is left untouched.

### 1C. Enter the new folder

```bash
cd "$case_dir"
```

**What it does:** Moves into the new case folder.

Your prompt may show the new folder name. If `cd` reports an error, stop before creating any files.

### 1D. Check where you are

```bash
pwd
```

**What it does:** Prints your current folder so you can confirm you’re in the right case.

Expect a path under your home directory ending in `linux-dfir-cron.` plus random characters. Stop if you are not in the new case.

### 1E. Keep new files private

```bash
umask 077
```

**What it does:** Makes new case files private by default.

No output is normal. New files and folders created from this shell will be private by default.

### 1F. Use UTC for the session

```bash
export TZ=UTC
```

**What it does:** Uses UTC for time displays in this shell.

No output is normal. UTC gives you a common time reference for the case.

### 1G. Create the case subfolders

```bash
mkdir -p fixture/etc/cron.d fixture/var/log/lab source evidence working extracted reports
```

**What it does:** Creates separate folders for fixtures, evidence, working copies, extracts, and reports.

`fixture` holds the sample input. `source`, `evidence`, and `working` keep the three images separate. `extracted` holds recovered copies, and `reports` holds verification notes.

### 1H. Verify the case subfolders

```bash
ls -d fixture source evidence working extracted reports
```

**What it does:** Lists the case folders so you can confirm they exist.

Expect all six folder names. If a name is missing, check your working directory and Step 1G.

### 1I. Check the required tools

```bash
command -v mkfs.ext4 dd sha256sum fls icat
```

**What it does:** Checks that the required imaging and recovery tools are installed.

Expect five paths. If `fls`, `icat`, or `mkfs.ext4` is missing, run the two install commands below, one at a time, on your authorized Kali VM. Then rerun the check.

```bash
sudo apt update
```

**What it does:** Refreshes Kali’s package list.

Run this only after the package list refreshes:

```bash
sudo apt install sleuthkit e2fsprogs
```

**What it does:** Installs The Sleuth Kit and Linux filesystem utilities.

The lab commands below do not need `sudo`.

## Step 2: Build the practice evidence

**What is cron?** Cron is a Linux feature that runs scheduled tasks automatically. For example, a system may use it to perform a regular health check. A scheduled task appearing in an alert does not automatically mean it was unauthorized. The jobs below exist only as practice records.

A **fixture** is a set of practice files with known contents. Both entries below go into `fixture/etc/cron.d`, a folder inside the case. They never go into Kali’s real `/etc/cron.d` and are not run.

### 2A. Write the approved comparison job

```bash
printf '0 * * * * root /usr/bin/true\n' > fixture/etc/cron.d/approved-health
```

**What it does:** Writes the approved example job into the fixture folder, not the live scheduler.

No output is normal. This is the job that will match the approved ticket.

### 2B. Write the job being investigated

```bash
printf '*/5 * * * * root /usr/bin/true\n' > fixture/etc/cron.d/sync-check
```

**What it does:** Writes the simulated job under investigation into the fixture folder, not the live scheduler.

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

**What it does:** Creates the simulated sign-in, file-change, and process activity log.

Paste the entire block through `EOF`, on a line by itself. This is one command with a multiline input, not multiple shell commands. The log records a sign-in, file change, process start, alert, and an approved comparison run.

### 2D. Write the change log

```bash
cat > fixture/var/log/lab/changes.csv <<'EOF'
ticket,host,job,status
CHG-0042,linux-lab-01,approved-health,approved
EOF
```

**What it does:** Creates the simulated approval record for comparison with the job found.

Paste through `EOF`. The only ticket in this exercise, `CHG-0042`, is for `approved-health`.

### 2E. Create an empty image file

```bash
(set -o noclobber; : > source/linux-lab.ext4)
```

**What it does:** Creates the image file without overwriting an existing file.

This creates a zero-byte regular file and refuses to overwrite an existing one. If it already exists, stop; use a new case folder rather than reformatting old evidence.

### 2F. Set the image size

```bash
truncate -s 64M source/linux-lab.ext4
```

**What it does:** Sets the new image file to 64 MiB.

The file now has a logical size of 64 MiB. Use the exact relative file path shown, never a physical drive or a path under `/dev`.

### 2G. Put the fixture into the image

```bash
mkfs.ext4 -q -F -d fixture source/linux-lab.ext4
```

**What it does:** Builds an Ext4 filesystem in the image file and adds the fixture files.

This formats the file just created as ext4 and copies the fixture into it. It is quiet on success. The exercise image contains a single filesystem, not a complete drive with a partition table.

## Step 3: Acquire and verify the image

**What is a forensic image?** A forensic image is a file representing the contents and organization of a storage device or volume. For example, an analyst can examine a copy of a USB drive instead of repeatedly accessing the original device. The practice image in this guide was deliberately created for training.

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file. For example, an analyst can compare a file's fingerprint before and after examining it. Matching fingerprints provide strong evidence that its contents have not changed.

Here the source is the image file you just built. `if=` names the input; `of=` names the output. **Read both paths before pressing Enter.** `dd` can overwrite its output. Use a fresh case and never point it at a live device for this lab.

### 3A. Acquire a copy

```bash
dd if=source/linux-lab.ext4 of=evidence/EVID-001.ext4 bs=4M status=progress
```

**What it does:** Copies the synthetic image to the evidence folder and displays progress.

Expect a copy summary for 67,108,864 bytes. `bs=4M` is the amount `dd` reads or writes per block, not the image size.

### 3B. Hash the source and evidence copy

```bash
sha256sum source/linux-lab.ext4 evidence/EVID-001.ext4 | tee reports/acquisition-hashes.txt
```

**What it does:** Prints and saves checksums for both images so you can compare them.

The two 64-character fingerprints must match. `tee` displays them and saves the same output. Stop if the hashes differ.

### 3C. Compare the copies byte for byte

```bash
cmp -s source/linux-lab.ext4 evidence/EVID-001.ext4 && echo "Source and evidence copy match"
```

**What it does:** Compares the source and evidence byte for byte and prints a message if they match.

Expect the match message. If it does not appear, stop and check the files.

### 3D. Make a separate working copy

```bash
cp -- evidence/EVID-001.ext4 working/EVID-001.ext4
```

**What it does:** Makes a separate copy for examination.

No output is normal. Analyze this working copy, not the evidence copy.

### 3E. Record the working-copy hash

```bash
sha256sum working/EVID-001.ext4 | tee reports/working-before.sha256
```

**What it does:** Saves the working copy’s starting checksum.

Compare the displayed fingerprint with both values in Step 3B. All three must match.

### 3F. Remove write permission from both copies

```bash
chmod a-w evidence/EVID-001.ext4 working/EVID-001.ext4
```

**What it does:** Removes write permissions from both copies to prevent accidental edits.

No output is normal. This is an accidental-write safeguard, not a hardware write blocker. In a real case, also document the authorization, evidence ID, examiner, UTC time, source, destination, tools, and hashes.

## Step 4: Find and extract artifacts without mounting the image

**What is The Sleuth Kit?** The Sleuth Kit is a collection of forensic tools used to examine storage images. For example, an analyst can list files inside an image and extract a copy of a specific file for review. It helps verify findings without modifying the original image.

**What is an artifact?** An artifact is a piece of information that may help explain an event, such as a saved log or a job configuration file. In this lab, the artifacts are the four selected training files.

### 4A. List the files in the image

```bash
fls -u -r -p working/EVID-001.ext4 > reports/file-list.txt
```

**What it does:** Lists allocated files and their paths from the working image without mounting it.

No terminal output is normal: `>` sent the listing to a report file. `-u` lists allocated entries, `-r` includes subdirectories, and `-p` prints full paths within the image.

### 4B. Find the four paths for this case

```bash
grep -E 'etc/cron.d/(sync-check|approved-health)$|var/log/lab/(events|changes)\.csv$' reports/file-list.txt
```

**What it does:** Finds the two cron files and two logs in that listing.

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

**What it does:** Defines a helper that finds a file’s ID in the listing and recovers it with Sleuth Kit.

Paste the complete block through the closing `}`. This only defines `extract`. Later calls look up the inode from your own listing and use `icat` to copy the contents out of the image. They do not execute the extracted files.

### 4D. Extract the investigated job

```bash
extract etc/cron.d/sync-check sync-check
```

**What it does:** Recovers the cron entry that triggered the lab alert.

No output is normal. The second name is the filename that will appear under `extracted`.

### 4E. Extract the approved comparison job

```bash
extract etc/cron.d/approved-health approved-health
```

**What it does:** Recovers the separately approved cron entry for comparison.

No output is normal. This is the comparison file, not another alert.

### 4F. Extract the event log

```bash
extract var/log/lab/events.csv events.csv
```

**What it does:** Recovers the simulated event timeline.

No output is normal. This file contains the simulated timeline.

### 4G. Extract the change log

```bash
extract var/log/lab/changes.csv changes.csv
```

**What it does:** Recovers the simulated change-ticket log.

No output is normal. If the file is missing, check the exact path in Step 4B; it includes `/lab/`.

### 4H. List the four extracted files

```bash
ls -lh extracted
```

**What it does:** Lists the recovered files and their sizes.

Expect four nonempty files: `approved-health`, `changes.csv`, `events.csv`, and `sync-check`. Stop here if any file is missing or zero bytes.

### 4I. Record their hashes

```bash
(cd extracted && sha256sum -- approved-health changes.csv events.csv sync-check) > reports/artifact-hashes.txt
```

**What it does:** Saves checksums for all four recovered files.

No output is normal. The parentheses temporarily enter `extracted` just for this command, so your terminal stays in the case root. The report stores the hashes of the extracted copies.

This lab used The Sleuth Kit, not Velociraptor, FTK Imager, or KAPE. [Sleuth Kit: fls](https://www.sleuthkit.org/sleuthkit/man/fls.html) · [icat](https://www.sleuthkit.org/sleuthkit/man/icat.html)

## Step 5: Verify the evidence and reconstruct the timeline

**What is an evidence timeline?** A timeline places evidence in the order events occurred. For example, it can help compare a sign-in, a file change and a later alert. Events close together in time do not automatically prove one caused the other.

### 5A. Check the extracted-file hashes (optional checkpoint)

```bash
(cd extracted && sha256sum -c ../reports/artifact-hashes.txt)
```

**What it does:** Checks the recovered files against their recorded checksums.

Expect four `OK` lines. This confirms the files still match the fingerprints recorded after extraction.

### 5B. Read the job definitions

```bash
cat extracted/sync-check extracted/approved-health
```

**What it does:** Displays both cron definitions side by side for review.

You should see two cron definitions. A definition only shows what was configured. It does not show that a job ran.

### 5C. Pull the alert and related events

```bash
grep -nE 'SOC-017|sync-check|session=81' extracted/events.csv
```

**What it does:** Finds the alert, job name, and session ID in the simulated timeline.

`grep` filters lines and `-n` shows their source line numbers. Find alert `SOC-017` and work backward through the process start, file write, and sign-in.

### 5D. Check the list of approved changes

```bash
cat extracted/changes.csv
```

**What it does:** Displays the change-ticket record so you can check what was approved.

Expect `CHG-0042` for `approved-health`. A missing record for `sync-check` means authorization is unverified in this dataset, not necessarily that approval never existed.

### 5E. Confirm the working image did not change

```bash
sha256sum -c reports/working-before.sha256
```

**What it does:** Verifies that examination did not change the working image.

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

### 6A. Save the handoff

```bash
cat > reports/watch-handoff.txt <<'EOF'
Alert: SOC-017 flagged sync-check on linux-lab-01.
Evidence: The verified image held the job definition. Session 81 links the sign-in to the file write. A separate process-start record shows cron ran the job. CHG-0042 approves approved-health, not sync-check.
Verdict: Execution confirmed in the simulated records. Authorization unverified. No compromise established.
Action: Ask the Linux owner to verify the change and session, and record the result for the next watch.
EOF
```

**What it does:** Writes a short handoff documenting the evidence, verdict, and follow-up.

Paste the full block through `EOF`. It saves your handoff without printing anything.

### 6B. Read the saved handoff

```bash
cat reports/watch-handoff.txt
```

**What it does:** Prints the saved handoff for a final review.

Expect the four handoff lines. Check that the verdict separates what the logs show from what the watch still needs to verify.

The workflow follows [NIST’s forensic sequence](https://csrc.nist.gov/pubs/sp/800/86/final): collection, examination, analysis, and reporting.

## Step 7: Close out the lab

Make sure `extracted` has **four nonempty files**, the image verification reports **`OK`**, and your notes separate the approved control from the **unverified** `sync-check` job. Save the timeline and handoff in `reports/`. The best next investigative step is to check the change system and ask the Linux owner whether session 81 and the job were expected. Don't treat a missing ticket in a limited export as proof a change was unauthorized.

## Summary of findings

| Check | What was found | What it means |
|---|---|---|
| Image integrity | Source and working-copy checks matched. | The practice image remained unchanged. |
| File recovery | Four selected files extracted. | The analyst could retrieve the intended evidence. |
| Simulated activity | Session 81 linked a sign-in to a job file change; the separate log recorded a job run. | The supplied training records support the timeline. |
| Authorization | Ticket covered a different job. | Approval of the investigated job remained unverified. |

**Conclusion:** The simulated job ran, but authorization remained unresolved. No real intrusion or compromise was established.

## MITRE ATT&CK mapping

**[T1053.003: Cron](https://attack.mitre.org/techniques/T1053/003/)** covers misuse of Linux’s built-in scheduler, which runs jobs automatically.

- **What the lab showed:** A file defined the `sync-check` job. A separate simulated log showed that the job ran.
- **What was still unknown:** The only approval ticket covered a different job. Approval for `sync-check` was unverified, and the evidence did not show a break-in.
- **Next step:** Ask the system owner who set up the job and whether it was approved.

## Screenshots from the rerun

Expand a group to see the screenshots in terminal order. The four extraction commands share one screenshot; run them individually as shown in Step 4.

<details>
<summary>Figures 1–8: Workspace and tools</summary>

### Figure 1: Create a fresh case directory

![Create a fresh case directory](assets/01_create_case_directory.png)

Makes a new folder without overwriting an earlier case.

### Figure 2: Enter the case directory

![Enter the case directory](assets/02_enter_new_case.png)

Moves the shell into the new workspace.

### Figure 3: Verify the case path

![Verify the case path](assets/03_verify_case_path.png)

Confirms the location before writing any files.

### Figure 4: Set private defaults

![Set private defaults](assets/04_set_private_permissions.png)

Restricts permissions on newly created files.

### Figure 5: Use UTC

![Use UTC](assets/05_set_utc.png)

Sets a shared time reference for this shell.

### Figure 6: Create the case subfolders

![Create the case subfolders](assets/06_create_case_subfolders.png)

Separates fixtures, images, extracted files, and reports.

### Figure 7: Verify the case subfolders

![Verify the case subfolders](assets/07_verify_case_subfolders.png)

Lists all six expected folders.

### Figure 8: Check the forensic tools

![Check the forensic tools](assets/08_check_tools.png)

Confirms the required programs are on the command path.

</details>

<details>
<summary>Figures 9–15: Practice evidence and source image</summary>

### Figure 9: Create the approved job fixture

![Create the approved job fixture](assets/09_write_approved_job.png)

Adds a harmless comparison job inside the fixture.

### Figure 10: Create the job under review

![Create the job under review](assets/10_write_sync_check_job.png)

Adds the harmless `sync-check` definition inside the fixture.

### Figure 11: Build the sample event log

![Build the sample event log](assets/11_write_simulated_event_log.png)

Records the simulated sign-in, file write, process start, and alert.

### Figure 12: Build the change log

![Build the change log](assets/12_write_change_log.png)

Records the approved change for `approved-health`.

### Figure 13: Create an empty image file

![Create an empty image file](assets/13_create_empty_image.png)

Uses overwrite protection when creating the source file.

### Figure 14: Set the image size

![Set the image size](assets/14_size_source_image.png)

Sizes the regular file to 64 MiB.

### Figure 15: Build the ext4 fixture

![Build the ext4 fixture](assets/15_build_ext4_fixture.png)

Packages the practice files in the ext4 image.

</details>

<details>
<summary>Figures 16–21: Acquisition and verification</summary>

### Figure 16: Acquire the evidence image

![Acquire the evidence image](assets/16_acquire_evidence_image.png)

Copies 67,108,864 bytes from the source file.

### Figure 17: Compare acquisition hashes

![Compare acquisition hashes](assets/17_compare_acquisition_hashes.png)

Shows matching SHA-256 values for the source and evidence copy.

### Figure 18: Verify the byte comparison

![Verify the byte comparison](assets/18_verify_byte_comparison.png)

Confirms both files match byte for byte.

### Figure 19: Make the working copy

![Make the working copy](assets/19_copy_working_image.png)

Keeps the acquired evidence separate from the analysis copy.

### Figure 20: Record the working-copy hash

![Record the working-copy hash](assets/20_hash_working_image.png)

Saves the starting fingerprint for the final integrity check.

### Figure 21: Protect both copies

![Protect both copies](assets/21_protect_image_copies.png)

Removes write permission to help prevent accidental changes.

</details>

<details>
<summary>Figures 22–27: Artifact listing and extraction</summary>

### Figure 22: List files without mounting

![List files without mounting](assets/22_list_image_files.png)

Saves the filesystem listing from `fls`.

### Figure 23: Locate the four artifacts

![Locate the four artifacts](assets/23_locate_target_artifacts.png)

Shows the paths and inode numbers for both jobs and both logs.

### Figure 24: Define the extraction helper

![Define the extraction helper](assets/24_define_extraction_helper.png)

Finds each inode by path and reads it with `icat`.

### Figure 25: Extract all four files

![Extract all four files](assets/25_extract_four_artifacts.png)

Copies both job definitions and both CSV files without running anything.

### Figure 26: Check the extracted files

![Check the extracted files](assets/26_verify_four_extracted_files.png)

Shows all four extracted files are present and nonempty.

### Figure 27: Record the extracted-file hashes

![Record the extracted-file hashes](assets/27_record_artifact_hashes.png)

Saves the fingerprints for later verification.

</details>

<details>
<summary>Figures 28–32: Timeline, integrity, and handoff</summary>

### Figure 28: Read the two cron definitions

![Read the two cron definitions](assets/28_compare_cron_definitions.png)

Shows what each job was set to run, not whether it ran.

### Figure 29: Trace the alert back to its supporting events

![Trace the alert back to its supporting events](assets/29_reconstruct_alert_timeline.png)

Links the sign-in and file write by session 81; a separate event shows execution in the simulated records.

### Figure 30: Check the approval record

![Check the approval record](assets/30_verify_change_ticket.png)

Shows CHG-0042 covers `approved-health`, not `sync-check`.

### Figure 31: Recheck image integrity

![Recheck image integrity](assets/31_verify_working_image_integrity.png)

The working copy returns `OK` against its starting hash.

### Figure 32: Review the saved handoff

![Review the saved handoff](assets/33_review_watch_handoff.png)

Confirms the notes distinguish simulated execution, unverified authorization, and no established compromise.

</details>

## References

- [NIST SP 800-86: Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final)
- [The Sleuth Kit: fls](https://www.sleuthkit.org/sleuthkit/man/fls.html) and [icat](https://www.sleuthkit.org/sleuthkit/man/icat.html)
- [GNU Coreutils: dd](https://www.gnu.org/software/coreutils/manual/html_node/dd-invocation.html) and [SHA-2 checksums](https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html)
- [MITRE ATT&CK T1053.003: Cron](https://attack.mitre.org/techniques/T1053/003/)
