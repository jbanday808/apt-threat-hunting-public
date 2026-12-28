# Troubleshooting: Errors and Fixes

[Back to the Linux Forensics Cheat Sheet](../../../digital-forensics/linux-forensics-cheat-sheet/README.md) · [Network capture](../../../digital-forensics/linux-forensics-cheat-sheet/README.md#step-7-capture-or-review-authorized-network-traffic) · [Disk imaging](../../../digital-forensics/linux-forensics-cheat-sheet/README.md#step-8-verify-a-working-image-and-review-it-in-autopsy)

Use this page when a lab command fails. Check the fix before calling the result verified. Keep original evidence unchanged.

**What is troubleshooting?** Troubleshooting is the process of identifying why a command or tool did not work. For example, a capture command may fail because it uses an example interface name instead of a real one. Correct the issue, repeat the relevant check and verify the result.

| Issue | Meaning | Fix and commands |
|---|---|---|
| Network interface not found | The example interface name was not available. | [Check interfaces](#1-tcpdump-lab_iface-no-such-device-exists) |
| HTTP 404 | The requested training document was not found. | [Check the local test file](#2-curl-http-404-for-training-notetxt) |
| Missing image | The input file did not exist. | [Prepare the training image](#3-dd-failed-to-open-training-sourceimg-no-such-file-or-directory) |
| Autopsy cannot find image | The supplied path did not locate the file. | [Verify the correct path](#4-autopsy-image-file-not-found) |

## 1. tcpdump: `LAB_IFACE: No such device exists`

**Cause:** `LAB_IFACE` is an example, not a real interface name.

**Fix:** List interfaces, then use `lo` for the local-only exercise. Save to a fresh PCAP filename if you already have one you want to keep.

```bash
ip -br link
```

**What it does:** Shows the actual network interface names on your lab system.

```bash
sudo tcpdump -nn -i lo -c 20 -w demo-loopback.pcap 'tcp port 8765'
```

**What it does:** Captures up to 20 packets on loopback for the local demo port and saves them.

**Verify:** The listener says `listening on lo`. After sending one local request, stop the capture with Ctrl+C if necessary and read the saved file. Packet rows with `127.0.0.1` and port `8765` verify saved traffic; the listener message alone does not.

```bash
sudo tcpdump -nn -r demo-loopback.pcap
```

**What it does:** Reads the saved loopback capture and displays numeric addresses and ports.

See [Figure 9 and Step 7](../../../digital-forensics/linux-forensics-cheat-sheet/README.md#loopback-practice-start-the-capture).

## 2. curl: HTTP 404 for `training-note.txt`

**Cause:** The server responded, but couldn’t find the note in the folder it was serving. In the lab screenshot, the server was started from the home folder with a relative `fixture` path.

**Fix:** Stop the earlier server with Ctrl+C. In the correct lab folder, check that the note exists, then start the server using the absolute folder path.

```bash
pwd
ls -l -- fixture/training-note.txt
```

**What it does:** Shows your current folder and confirms that the example note exists.

```bash
python3 -m http.server 8765 --bind 127.0.0.1 --directory "$PWD/fixture"
```

**What it does:** Serves the fixture folder on loopback only, without making it reachable from other machines.

**Verify:** In another terminal, run the command below. Success shows the training note, not an HTML error. Stop the server after the test.

```bash
curl --noproxy '*' -fsS http://127.0.0.1:8765/training-note.txt
```

**What it does:** Requests the example note from the local server without using a proxy.

See [Figures 7–8](../../../digital-forensics/linux-forensics-cheat-sheet/README.md#loopback-practice-troubleshoot-an-http-404).

## 3. dd: `failed to open 'training-source.img': No such file or directory`

**Cause:** The source image does not exist at the input path, or the command was run from a different folder.

**Fix:** Check your location and the image name. If the image doesn’t exist, follow [Create a synthetic source image](../../../digital-forensics/linux-forensics-cheat-sheet/README.md#create-a-synthetic-source-image-if-you-dont-have-one). Never substitute a live `/dev/…` disk for the practice file.

**Verify:** `dd` reports bytes copied, and the two SHA-256 checksums match. If `conv=excl` says the output already exists, keep the old file and choose a new output filename rather than overwriting it.

```bash
pwd
ls -l -- training-source.img
```

**What it does:** Shows the current folder and checks that the source image exists before copying.

```bash
sha256sum -- training-source.img training-working.img
```

**What it does:** Prints both image checksums so you can verify that the working copy matches.

See [Figures 10–13 and Step 8](../../../digital-forensics/linux-forensics-cheat-sheet/README.md#step-8-verify-a-working-image-and-review-it-in-autopsy).

## 4. Autopsy: `Image file not found`

**Fix:** Run `realpath -e -- training-working.img` in the lab folder. If it returns a path, paste that full path into Autopsy. Select the **verified working copy**, not the source. For the Step 8 fixture, choose **Partition** if legacy Autopsy asks: the image contains an Ext2 filesystem without a partition table.

**Verify:** Autopsy lists the filesystem and can display `training-note.txt`. Recheck the working-copy SHA-256 after review. If the checksum differs, stop and document the mismatch rather than continuing with that copy.

[All troubleshooting guides](../../README.md)
