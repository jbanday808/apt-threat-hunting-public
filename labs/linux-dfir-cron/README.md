# Linux Forensic Imaging and Cron Investigation

This beginner lab shows how to make and verify a forensic working copy, extract four files with The Sleuth Kit, and trace an alert back to a recorded sign-in and file change. It records a completed Kali workflow on **synthetic evidence**. It is separate from the APT29 hunt and is not a production incident.

**Question:** Did the unfamiliar scheduled job only exist on disk, or did it also run? What can the available records prove about its authorization?

**Result:** The acquired image matched the source. The working image later returned `OK` against its recorded SHA-256. The supplied records show that `sync-check` ran, but the available change record approves only the separate `approved-health` job. No compromise was established.

## Before you start

- Allow about 30–40 minutes and use an authorized Kali VM. Start `bash` and keep the same terminal open.
- Run the blocks in order. Commands create a **regular 64 MiB image file** inside a new case folder, not a copy of a host disk. Allow room for the source, evidence, and working images.
- The sample cron definitions point at the harmless `/usr/bin/true`. They are only data inside the fixture. Do not write them to the operating system’s real cron directories or install a job.
- Tools used: `mkfs.ext4` builds the ext4 fixture, `dd` copies its bytes, `sha256sum` checks integrity, and The Sleuth Kit’s `fls` and `icat` list and extract artifacts without mounting the image.

## Step 1: Set the scope and check your tools

Start Bash by running `bash`, then run:

```bash
umask 077
export TZ=UTC
case_dir=$(mktemp -d "$HOME/linux-dfir-cron.XXXXXX")
cd "$case_dir" || exit 1
mkdir -p fixture/etc/cron.d fixture/var/log/lab \
  source evidence working extracted reports
printf 'Case directory: %s\n' "$case_dir"
for tool in mkfs.ext4 dd sha256sum fls icat; do
  command -v "$tool" || printf 'Missing: %s\n' "$tool"
done
```

If a tool is missing, use `sudo apt update` and `sudo apt install sleuthkit e2fsprogs` on your own Kali VM before continuing. The evidence steps themselves don’t need `sudo`. In a real case, you’d also record who authorized collection, the system and time window, and where evidence may be stored.

## Step 2: Create the practice evidence

The fixture has **two scheduled jobs**. One has an approved change record; the other has an alert and no matching approval in the supplied records. Write the files only under your case folder:

```bash
printf '0 * * * * root /usr/bin/true\n' > fixture/etc/cron.d/approved-health
printf '*/5 * * * * root /usr/bin/true\n' > fixture/etc/cron.d/sync-check

cat > fixture/var/log/lab/events.csv <<'EOF'
utc,host,event,account,job,detail
2026-12-14T11:00:00Z,linux-lab-01,process_start,root,approved-health,parent=cron command=/usr/bin/true
2026-12-14T11:58:00Z,linux-lab-01,login_success,svc-maint,,session=81 method=ssh
2026-12-14T12:04:00Z,linux-lab-01,file_write,svc-maint,sync-check,session=81 path=/etc/cron.d/sync-check
2026-12-14T12:05:00Z,linux-lab-01,process_start,root,sync-check,parent=cron command=/usr/bin/true
2026-12-14T12:05:07Z,linux-lab-01,soc_alert,,sync-check,alert_id=SOC-017
EOF

cat > fixture/var/log/lab/changes.csv <<'EOF'
ticket,host,job,status
CHG-0042,linux-lab-01,approved-health,approved
EOF

(set -o noclobber; : > source/linux-lab.ext4) &&
  truncate -s 64M source/linux-lab.ext4 &&
  mkfs.ext4 -q -F -d fixture source/linux-lab.ext4
```

`mkfs.ext4` formats **only the newly created image file** and copies the fixture into it. Never substitute a device such as `/dev/sda`. The image contains one filesystem with no partition table, so you don’t need a partition offset. The CSV is a **normalized teaching fixture**, not an export from a live Linux host.

## Step 3: Acquire, verify, and protect the evidence

Treat the fixture image as the source. `dd` reads the regular file named by `if=` and writes the copy named by `of=`. It can overwrite its output, so verify both relative paths and never point either argument at a live device for this lab. `bs=4M` sets the copy block size. `sha256sum` fingerprints the bytes, and `cmp` checks the bytes directly. Work only on a separate copy.

```bash
dd if=source/linux-lab.ext4 of=evidence/EVID-001.ext4 bs=4M status=progress

sha256sum source/linux-lab.ext4 evidence/EVID-001.ext4 \
  | tee reports/acquisition-hashes.txt

cmp -s source/linux-lab.ext4 evidence/EVID-001.ext4 \
  && echo "Acquired image matches the source byte for byte"

cp -- evidence/EVID-001.ext4 working/EVID-001.ext4
sha256sum working/EVID-001.ext4 | tee reports/working-before.sha256
chmod a-w evidence/EVID-001.ext4 working/EVID-001.ext4
```

**Stop if the source and acquired hashes differ, or if the working-copy hash differs from them.** Hashes verify that the copies match; a hash by itself doesn’t prove who collected the evidence or how. Record the case ID, evidence ID, examiner, UTC acquisition time, source, destination, tool, and hash. The read-only permissions here are a lab safeguard, **not** a hardware write blocker or a substitute for chain of custody.

## Step 4: Find and extract the evidence without mounting the image

```bash
fls -u -r -p working/EVID-001.ext4 > reports/file-list.txt
grep -E 'etc/cron.d/(sync-check|approved-health)$|var/log/lab/(events|changes).csv$' \
  reports/file-list.txt
```

Expect **four paths**. In the listing, the number before the colon is the **inode**, the filesystem’s identifier for that file. Use the listing to extract each artifact with `icat`:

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

extract etc/cron.d/sync-check sync-check &&
extract etc/cron.d/approved-health approved-health &&
extract var/log/lab/events.csv events.csv &&
extract var/log/lab/changes.csv changes.csv &&
(cd extracted && sha256sum -- *) > reports/artifact-hashes.txt
```

If any extraction fails, stop and check the exact path in the file listing. For example, the change log is `var/log/lab/changes.csv`, not `var/log/changes.csv`. `fls -u -r -p` lists allocated entries recursively with paths. `icat` copies out a file by inode. Neither runs a scheduled job. This lab used offline extraction with The Sleuth Kit; it did not use Velociraptor, FTK Imager, or KAPE. [Sleuth Kit: fls](https://www.sleuthkit.org/sleuthkit/man/fls.html) · [icat](https://www.sleuthkit.org/sleuthkit/man/icat.html)

## Step 5: Verify the extracted files and build the timeline

```bash
ls -lh extracted
(cd extracted && sha256sum -c ../reports/artifact-hashes.txt)
grep -n '^' extracted/sync-check extracted/approved-health
grep -nE 'SOC-017|sync-check|session=81' extracted/events.csv
grep -nE 'approved-health|sync-check' extracted/changes.csv
sha256sum -c reports/working-before.sha256
```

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
