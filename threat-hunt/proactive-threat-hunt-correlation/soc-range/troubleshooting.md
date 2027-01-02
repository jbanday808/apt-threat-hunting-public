# SOC Range Correlation – Troubleshooting

[Back to the SOC Range overview](README.md) · [Complete correlation walkthrough](../guides/complete-step-by-step.md)

## 1. Python cannot open the script

**Error:** `python3: can't open file '/home/[redacted]/correlate_hunts.py': [Errno 2] No such file or directory`

**Cause:** The command was run from the home directory instead of the repository's correlation project.

**Fix:** Open the correct directory first.

```bash
cd ~/apt-threat-hunting-public/threat-hunt/proactive-threat-hunt-correlation
```

**Example:** Run a file search in the home folder when its location is uncertain.

```bash
find ~ -name correlate_hunts.py -type f 2>/dev/null
```

**Result:** The script location was confirmed, and Python ran successfully.

## 2. Ensure the combined layer includes the latest case

**Issue:** An older local checkout or previously generated JSON may reflect SOC337 only (11 investigations, 35 techniques), or SOC337 and SOC343 (12 investigations, 39 techniques).

**Fix:** Pull the latest changes, then regenerate the combined dataset.

```bash
git pull --ff-only
```

```bash
python3 correlate_hunts.py --soc-cases
```

**Verified Python output after SOC220:**

```text
13 investigations | 40 unique techniques
Highest overlap: 4 investigations
```

**Result:** The combined layer was regenerated and the original proactive baseline and Defender review remained separate.

## 3. Finding the score in Navigator

**Issue:** The colored technique cell does not always display the numerical score directly.

**Fix:** Open the current combined JSON through **Open Existing Layer → Upload from local**, select the technique, and use **Technique Controls → Score** (bar-chart icon). Inspect the field without changing it.

**Result:** The new combined JSON has T1204.002 at 30, meaning three mapped investigations. The [original SOC343 screenshot](../screenshots/13_soc343_navigator_score_20_original.png) historically showed 20 before SOC220; the analyst's [SOC220 screenshot](../screenshots/14_soc220_navigator_score_30_original.png) confirms the current value of 30.

[Return to the SOC Range correlation guide](README.md).
