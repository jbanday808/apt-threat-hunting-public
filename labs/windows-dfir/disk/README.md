# Investigation 1: Verify and read a synthetic disk image

## Evidence screenshots

[Open the numbered figures and short captions](screenshots/README.md).

[DFIR overview](../README.md) · [Completed disk report](incident-report.md) · [Next: Memory investigation](../memory/README.md)

**Question:** Can two tools read the same known file from a synthetic filesystem image without changing the evidence?

**You need:** An authorized Kali VM (classic Autopsy, `mkfs.ext2`, `sha256sum`), an authorized Windows VM (free FTK Imager and PowerShell), and an approved way to transfer two files between them. Allow about 25 minutes if tools are installed. Only the synthetic image and its checksum are transferred; do not use a physical disk or mount the image.

## Step 1. Create the image on Kali

Run each command separately in the **same terminal**. A quiet return to the shell usually means success. If a command errors, stop before running the next one.

~~~bash
command -v autopsy mkfs.ext2 sha256sum
~~~

Expect a path for each command. If Autopsy is missing, install it from your authorized Kali package source. The Kali package is the classic browser version, not the newer desktop interface.

~~~bash
sudo apt install autopsy e2fsprogs
~~~

Run the install command only if a relevant package is missing. Then check the paths again. The remaining image-building commands do not need `sudo`.

~~~bash
LAB=$(mktemp -d "$HOME/dfir-practice.XXXXXX")
~~~

Creates a fresh private workspace and remembers its path.

~~~bash
cd "$LAB"
~~~

Enters that workspace. Stop if it fails.

~~~bash
mkdir source cases
~~~

Separates the practice input from Autopsy case files.

~~~bash
printf '%s\n' 'DFIR training evidence: review complete.' > source/training-note.txt
~~~

Creates the known file you will find in both tools.

~~~bash
(set -C; : > training.img) && truncate -s 16M training.img
~~~

Creates a blank 16 MiB **regular file** and refuses to replace an existing image.

~~~bash
mkfs.ext2 -q -F -d source training.img
~~~

Formats only that new file as Ext2 and copies the note into it. Never substitute a `/dev/` path.

~~~bash
sha256sum training.img > training.sha256
~~~

Saves the before-analysis checksum.

~~~bash
chmod a-w training.img
~~~

Removes the regular write bits to prevent accidental edits. It is not a hardware write blocker.

~~~bash
realpath training.img
~~~

Copy the printed path for the Autopsy import.

## Step 2. Read the note in classic Autopsy

~~~bash
autopsy -d "$LAB/cases"
~~~

Open the local URL printed in the terminal, usually `http://localhost:9999/autopsy`, **inside the Kali browser**. Keep the terminal running and don't expose the local service to other machines.

1. Create case `DFIR-Training` and add a lab host label such as `LAB-LINUX-01`. Use UTC and leave timeskew at zero unless you measured an offset.
2. Choose **Add Image File**. Paste the absolute path from Step 1. Select **Partition** (one filesystem) and **Symlink** (reference the existing file, do not move it).
3. Click **Next**. Keep the detected Ext2 type (`ext` in classic Autopsy) and its suggested mount-point label. Skip the optional MD5 check; you already saved a SHA-256 baseline. Click **Add → OK**.
4. Select the volume and choose **Analyze → File Analysis**. Open `training-note.txt` in the root file list. Expect **DFIR training evidence: review complete.** The `details` link shows image information, not the file list.
5. Press **Ctrl+C** in the Autopsy terminal when done.

~~~bash
sha256sum -c training.sha256
~~~

Run this in the lab directory. Expect `training.img: OK`. If it fails, stop and resolve the mismatch before relying on the analysis. If Autopsy can't find the image, confirm the image exists at the printed absolute path; don't create a duplicate case or substitute a different file. If a warning references an unrelated virtual entry, document it separately and verify whether it actually affects the target file.

## Step 3. Transfer only the image and checksum to Windows

Use your approved lab file transfer. If the Kali VM already runs SSH on the private lab network, you may use SCP from Windows. First, on Kali run:

~~~bash
pwd
~~~

Use this path in place of `KALI_LAB_DIR` below; include the initial `/`. The example assumes the fresh lab directory has no spaces.

~~~bash
ip -4 -br addr
~~~

Use the private VM adapter address, without the subnet suffix. Do not use the VPN interface.

~~~bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
~~~

If Windows asks you to trust this SSH server, compare the displayed ED25519 fingerprint with this known value before accepting. Use an approved transfer method instead if SSH is not configured or the key cannot be validated.

Now run in **Windows PowerShell**, replacing `KALI_USER`, `KALI_IP`, and `KALI_LAB_DIR` in each SCP line:

~~~powershell
$Dest = Join-Path $HOME 'DFIR-Training'
~~~

Sets the destination for this PowerShell session.

~~~powershell
New-Item -ItemType Directory -Path $Dest -Force
~~~

Creates the folder if needed. Keep existing copies in a separate folder if you are repeating the exercise.

~~~powershell
scp 'KALI_USER@KALI_IP:KALI_LAB_DIR/training.img' "$Dest"
~~~

Copies the practice image. If prompted, type your password only into the terminal.

~~~powershell
scp 'KALI_USER@KALI_IP:KALI_LAB_DIR/training.sha256' "$Dest"
~~~

Copies the previously recorded checksum. Stop if either file failed to copy.

~~~powershell
$Expected = ((Get-Content "$Dest\training.sha256" -TotalCount 1) -split '\s+')[0]
~~~

Reads the first field of the checksum file.

~~~powershell
$Actual = (Get-FileHash -Algorithm SHA256 "$Dest\training.img").Hash
~~~

Calculates SHA-256 on the Windows copy.

~~~powershell
$Actual -eq $Expected
~~~

Expect `True`. If `False`, don't rely on the Windows copy; compare the source, destination and transfer path.

## Step 4. Read the same note in FTK Imager

If you need the free Windows edition, get it from [Exterro](https://www.exterro.com/digital-forensics-software/ftk-imager). Extract the download first, then check the **installer's** digital signature, not the ZIP's. For this exercise, skip optional Apple device and Bonjour components and leave Defender exclusions unchecked. Do not disable endpoint protection.

1. Choose **File → Add Evidence Item → Image File** and open `training.img` from the Windows folder. Do not choose **Create Disk Image** or **Image Mounting**.
2. Expand `training.img` in the **Evidence Tree**, then expand the Ext2 volume and select its root.
3. Select `training-note.txt` in **File List**. If the preview is hex, switch to **Text**. Expect the same sentence you read in Autopsy.
4. Optional integrity checkpoint: rerun `Get-FileHash` and compare with `$Expected` after closing the evidence item.

## Step 5. Write the disk finding

Record **question, evidence IDs, filenames, tools/versions, checksum comparison, file path and content, limits, and next action**. Keep absolute user paths, private values, and raw evidence out of public reports. Passing this lab demonstrates two tools can read a known file from matching copies, not that a real computer was acquired or cleared. [Read the completed disk report](incident-report.md).

**References:** [Kali Autopsy package](https://www.kali.org/tools/autopsy/) · [Exterro FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager) · [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final)
