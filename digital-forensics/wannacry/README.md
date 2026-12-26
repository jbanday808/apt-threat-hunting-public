# Digital Forensics with Autopsy and The Sleuth Kit

[Back to walkthrough](../../malware/wannacry/README.md)

**Objective:** Preserve forensic evidence, examine its contents, recover files and verify that the recovered files have not changed.

**What is digital forensics?** Digital forensics is the process of collecting, protecting and examining digital evidence to understand what happened on a computer. For example, an analyst can examine saved Windows records or a storage image to identify relevant activity. Original evidence must be preserved so another analyst can verify the findings.

**Scope:** This lab used a constructed **32 MiB EXT4 training image** containing four safe text files from the WannaCry investigation. It was not a copy of the Windows VM or an actual infected computer. No malware executable, malware archive or raw Windows event logs were included in the training image.

## Step 10 – Prepare, examine and recover the evidence

### 1. Prepare the forensic tools

| Tool | What it does |
|---|---|
| Autopsy | Provides a visual interface for examining forensic images and their files. |
| The Sleuth Kit (TSK) | Provides command-line tools to examine filesystems and extract files from images. |
| fls | Lists files and their filesystem record numbers. |
| icat | Extracts the contents of a file using its record number. |
| mke2fs | Creates a Linux filesystem for this training exercise. |
| SHA-256 | Generates a digital fingerprint used to verify evidence integrity. |
| cmp | Compares two files byte for byte. |

~~~bash
command -v fls icat mke2fs autopsy
~~~

**Purpose:** Confirm that the required forensic tools are installed.

~~~bash
mkdir -p forensics/{staging,recovered,reports}
~~~

**Purpose:** Create separate folders for evidence copies, recovered files and reports.

~~~bash
sha256sum -c evidence/analysis.sha256
~~~

**Purpose:** Check the four original static-analysis evidence files against their recorded digital fingerprints.

**Finding:** All **four original Kali evidence files** returned OK.

**Why it matters:** Verifying the evidence before beginning gives the analyst a reliable starting point.

![Figure 37: Forensic tools available and original Kali evidence verified.](../../malware/wannacry/screenshots/37_digital_forensics_preparation.png)

*Figure 37: Forensic tools available and original Kali evidence verified.*

### 2. Stage the evidence

**What is evidence staging?** Evidence staging means preparing copies of the files needed for an investigation. For example, an analyst can copy four evidence reports into a separate working folder while keeping the original files unchanged. This protects original evidence from accidental changes.

~~~bash
cp evidence/ascii_strings.txt evidence/unicode_strings.txt evidence/analysis.sha256 rules/wannacry_combined_static_ioc.yar forensics/staging/
~~~

**Purpose:** Copy four text-based artifacts into the staging folder.

~~~bash
ls -lh forensics/staging/
~~~

**Purpose:** Confirm that the required files are present.

| File | What it contains |
|---|---|
| ascii_strings.txt | Readable text extracted from the sample. |
| unicode_strings.txt | Additional text stored in Unicode format. |
| analysis.sha256 | Recorded fingerprints of the original static case evidence. |
| wannacry_combined_static_ioc.yar | The defensive YARA detection rule. |

**Finding:** All four files were staged. No live malware was included.

**Why it matters:** The analyst can practice examining evidence without changing the original files or running malware.

![Figure 38: Two string reports, a manifest and the YARA rule staged.](../../malware/wannacry/screenshots/38_forensic_evidence_staging.png)

*Figure 38: Four staged text/report files, manifest and rule prepared.*

### 3. Create the forensic training image

**What is a forensic image?** A forensic image is a file that represents the contents and organization of a storage device or volume. For example, a forensic analyst may examine an image of a USB drive instead of repeatedly accessing the original device. In this lab, the image was created for training, not acquired from an infected computer.

**What is a 32 MiB EXT4 training image?** A small virtual storage file created for forensic practice. For example, it can hold four evidence documents just as a USB drive holds files. The 32 MiB is its capacity, and EXT4 is the Linux format that organizes the files.

- **32 MiB (mebibytes):** Its capacity is 33,554,432 bytes.
- **EXT4:** A Linux filesystem that organizes files, folders and their associated information.
- **Training image:** A simulated volume containing the four selected evidence files, not a copy of a compromised computer.

Use a new, unused image filename. Never run the filesystem creation command against an original evidence image or physical drive.

~~~bash
truncate -s 32M forensics/wannacry_training-evidence.img
~~~

**Purpose:** Create an empty 32 MiB (approximately 32 MB) training image file.

~~~bash
mke2fs -t ext4 -F -d forensics/staging forensics/wannacry_training-evidence.img
~~~

**Purpose:** Create an EXT4 filesystem inside the new image file and copy the staged artifacts into it.

~~~bash
file forensics/wannacry_training-evidence.img
~~~

**Purpose:** Verify the file format.

**Finding:** The image was successfully identified as an EXT4 filesystem.

**Why it matters:** The analyst now has a controlled training image containing known evidence, which can be examined without accessing a real infected system.

![Figure 39: Created and identified a raw 32 MiB EXT4 training image.](../../malware/wannacry/screenshots/39_forensic_disk_image_creation.png)

*Figure 39: Created and identified a raw 32 MiB EXT4 training image.*

### 4. Verify the image integrity

**What is SHA-256?** SHA-256 (Secure Hash Algorithm, 256-bit) creates a digital fingerprint of a file. For example, an analyst can record the fingerprint of a forensic image before examination and compare it again afterward. Matching fingerprints provide strong evidence that the image has not changed.

~~~bash
sha256sum forensics/wannacry_training-evidence.img > forensics/reports/image.sha256
~~~

**Purpose:** Record the training image's original SHA-256 fingerprint in a separate text file.

~~~bash
sha256sum -c forensics/reports/image.sha256
~~~

**Purpose:** Compare the current image fingerprint with the recorded value.

**Finding:** The image returned **OK**.

**Why it matters:** The analyst can repeat this check after the investigation to demonstrate that the image was preserved.

![Figure 40: Verified the training image SHA-256.](../../malware/wannacry/screenshots/40_forensic_image_integrity.png)

*Figure 40: Verified the training image SHA-256.*

### 5. Create an Autopsy case and import the image

**What is an Autopsy case?** An Autopsy case is a digital workspace used to organize a forensic investigation. For example, an analyst can create a case containing a training image, information about the evidence and the examination results. This keeps the investigation organized and easier to review.

1. Launch the classic Autopsy interface:

~~~bash
sudo autopsy
~~~

**Purpose:** Start the local forensic examination interface. Open the localhost URL displayed in the terminal, not an external website.

2. Select New Case. Enter the case name `WannaCry_Digital_Forensics` and description `WannaCry Forensic Evidence Analysis`.

![Figure 41: Created WannaCry Digital Forensics case in Autopsy.](../../malware/wannacry/screenshots/41_autopsy_case_creation.png)

*Figure 41: Created WannaCry Digital Forensics case in Autopsy.*

3. Add a training host (an entry representing the system or evidence source). Set the time zone to Pacific/Honolulu.

![Figure 42: Created the training host entry.](../../malware/wannacry/screenshots/42_autopsy_host_creation.png)

*Figure 42: Created the training host entry.*

4. Select Add Image and enter the full path of the constructed image. Select **Volume Image / Partition**, because this training image contains a filesystem directly rather than a full disk with a partition table. Preserve the original using a copy or read-only link as appropriate.
5. Keep the detected EXT settings and /1 mount point. Record the MD5 fingerprint if offered.

**What is MD5?** MD5 (Message Digest 5) is an older method for creating a digital fingerprint of a file. For example, Autopsy can calculate an MD5 fingerprint when importing an image. MD5 is no longer considered strong for security-sensitive verification, so SHA-256 was the primary integrity check in this lab.

**Finding:** Autopsy linked the evidence into its evidence locker, calculated MD5 and registered image `img1` and volume `vol1`.

![Figure 43: Autopsy calculated MD5, linked image img1 and added vol1.](../../malware/wannacry/screenshots/43_autopsy_image_details.png)

*Figure 43: Autopsy calculated MD5, linked image img1 and added vol1.*

6. Select the imported volume, then go to Analyze → File Analysis.

![Figure 44: EXT volume was selected for examination at /1/.](../../malware/wannacry/screenshots/44_autopsy_image_import_success.png)

*Figure 44: EXT volume was selected for examination at /1/.*

**Why it matters:** Autopsy can now display the files and filesystem information from the image without needing to start a computer from it.

### 6. Examine the files in Autopsy

**What is an inode?** An inode is a numbered record Linux uses to keep information about a file and locate its contents. For example, Autopsy showed the four evidence files with inode numbers 13 through 16 in the training image. A forensic analyst can use the recorded numbers to locate and recover the selected files.

| Inode observed | File identified |
|---|---|
| 13 | analysis.sha256 |
| 14 | ascii_strings.txt |
| 15 | unicode_strings.txt |
| 16 | wannacry_combined_static_ioc.yar |

**Finding:** Autopsy identified all four expected files. A warning appeared for the virtual `$OrphanFiles` entry, a special area forensic tools use to represent certain unlinked filesystem records. The warning did not prevent examination of the four intended files.

**Why it matters:** The analyst can identify and locate the expected evidence independently inside the forensic image. The warning was recorded as a limitation, not proof of deleted malware or additional compromise.

![Figure 45: Autopsy listed four files at inodes 13–16; virtual orphan entry warning noted.](../../malware/wannacry/screenshots/45_autopsy_file_analysis.png)

*Figure 45: Autopsy listed four files at inodes 13–16; virtual orphan entry warning noted.*

### 7. Recover and validate the evidence with The Sleuth Kit

**What is file recovery in this lab?** File recovery means retrieving files from a storage image for examination. For example, the analyst extracted four existing evidence files into a separate folder, then compared them with their original copies. This training exercise did not involve recovering deleted files.

The recorded inode numbers are specific to this training image. Verify the numbers before using them on another image.

~~~bash
fls forensics/wannacry_training-evidence.img
~~~

**Purpose:** Optionally list the files and inode numbers independently. Autopsy's file listing supplied the inode numbers in this investigation.

~~~bash
icat forensics/wannacry_training-evidence.img 13 > forensics/recovered/analysis.sha256
~~~

**Purpose:** Extract the original static evidence fingerprint manifest.

~~~bash
icat forensics/wannacry_training-evidence.img 14 > forensics/recovered/ascii_strings.txt
~~~

**Purpose:** Extract the ASCII strings report.

~~~bash
icat forensics/wannacry_training-evidence.img 15 > forensics/recovered/unicode_strings.txt
~~~

**Purpose:** Extract the Unicode strings report.

~~~bash
icat forensics/wannacry_training-evidence.img 16 > forensics/recovered/wannacry_combined_static_ioc.yar
~~~

**Purpose:** Extract the YARA detection rule.

### 8. Compare the recovered files and verify the image again

~~~bash
for f in analysis.sha256 ascii_strings.txt unicode_strings.txt wannacry_combined_static_ioc.yar; do cmp -s "forensics/staging/$f" "forensics/recovered/$f" && echo "$f: MATCH" || echo "$f: MISMATCH"; done
~~~

**Purpose:** Compare each recovered file with the corresponding staging original, byte for byte. MATCH means the two files contain exactly the same data.

~~~bash
sha256sum -c forensics/reports/image.sha256
~~~

**Purpose:** Confirm that the image's fingerprint still matches the value recorded before examination.

**Finding:** All **four recovered files matched their staging originals**, and the forensic image returned **OK** again.

**Why it matters:** The analyst successfully located, recovered and independently verified the selected evidence while preserving the training image.

The recovered `analysis.sha256` refers to the original static malware case files, not the constructed training image or staged YARA rule. Its archive and executable paths are intentionally absent from the image. The separate image manifest verifies the image itself.

![Figure 46: Recovered all four files byte-identically; image SHA-256 still OK.](../../malware/wannacry/screenshots/46_forensic_file_recovery_and_validation.png)

*Figure 46: Recovered all four files byte-identically; image SHA-256 still OK.*

## Summary of Findings

| Check | Verified result |
|---|---|
| Original static evidence | 4 of 4 files passed SHA-256 verification |
| Training image | 32 MiB EXT4 filesystem |
| Autopsy examination | 4 expected files identified |
| File recovery | 4 of 4 files recovered and matched byte for byte |
| Image integrity | SHA-256 matched before and after examination |
| Scope | Constructed training image; no live malware or acquired Windows disk |

**Conclusion:** The digital forensics lab demonstrated evidence preservation, filesystem examination, file recovery and integrity verification. All four recovered files matched their originals, and the image remained unchanged. The results do not establish that ransomware executed or that any system was compromised.

[Next: Incident report](../../incident-response/wannacry/incident-report.md)
