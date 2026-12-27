#!/usr/bin/env python3
"""Correlate completed proactive threat hunt layers for ATT&CK Navigator."""

# SCRIPT OVERVIEW
# | Step | Purpose                                             |
# | ---- | --------------------------------------------------- |
# | 1    | Load Python's built-in tools.                       |
# | 2    | Configure folders, files and colors.                |
# | 3    | Define a safe file-saving process.                  |
# | 4    | Accept analyst inputs.                              |
# | 5    | Read completed threat hunts.                        |
# | 6    | Add newly completed hunts.                          |
# | 7    | Validate techniques and prevent duplicate counting. |
# | 8    | Calculate scores and retain supporting evidence.    |
# | 9    | Create the combined color-coded matrix.             |
# | 10   | Save the results and display a summary.             |
# | 11   | Execute the automated workflow.                     |
#
# INTERVIEW Q&A
# Question: Describe a process or script you created that helped improve
# an organization.
#
# Answer: As part of my detection engineering portfolio, I created a Python
# workflow to address a common security challenge: manually comparing threat
# hunts. It automatically identifies shared attacker behaviors, prevents
# duplicate counting and generates a color-coded MITRE ATT&CK Navigator matrix.
# I validated it against 10 completed threat hunts covering 31 unique
# techniques. This approach can help security teams reduce manual work,
# standardize investigations and prioritize detection efforts. I demonstrated
# the workflow in my portfolio, not in an organizational production deployment.
#
# Follow-up: How did you validate the script?
# Answer: I compared its scores with the original matrix, then added a test hunt
# and verified that a shared technique's score increased from 40 to 50 while
# duplicate entries were counted only once.

# Step 1: Load Python's built-in tools.
# Reads command options, structured files, text patterns, groups and file paths.
import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

# Step 2: Configure the input folder, output file and score colors.
ROOT = Path(__file__).resolve().parent
LAYERS = ROOT / "layers"
OUTPUT = ROOT / "Combined_Threat_Hunts.generated.json"
# These two portfolio exercises are training controls, not threat hunts.
EXCLUDE = {"defender-email-awareness.json", "soc-escalation.json"}
COLORS = ["#f16b6b", "#ffb75f", "#f4df6c", "#8bd36c"]


# Step 3: Define a safe file-saving function.
def save(path, data):
    # Write the complete result first, then replace the destination.
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)


def main():
    # Step 4: Read the analyst's command-line inputs.
    # Accept a new hunt name, technique identifiers and an optional report link.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--add", nargs="+", metavar="VALUE",
                        help='New hunt name followed by mapped technique IDs')
    parser.add_argument("--reference", help="Optional public hunt report URL")
    args = parser.parse_args()

    # Step 5: Load the completed hunt layers.
    # Exclude the two training-only controls; keep combined files outside layers/.
    files = [p for p in sorted(LAYERS.glob("*.json")) if p.name not in EXCLUDE]
    cases = [(p, json.loads(p.read_text(encoding="utf-8-sig"))) for p in files]
    if not cases:
        parser.error("No completed hunt layers found in layers/.")

    versions = cases[0][1]["versions"]
    if args.reference and (not args.add or not args.reference.startswith("https://")):
        parser.error("--reference requires --add and an HTTPS report URL.")

    # Step 6: Add a new completed hunt when requested.
    # Assign 10 points to each unique mapped technique and retain its report link.
    new = None
    if args.add:
        name, *ids = args.add
        name = name.strip()
        if not name or not ids:
            parser.error('--add requires a hunt name and at least one technique ID.')
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        path = LAYERS / f"{slug}.json"
        if not slug or any(p.name.lower() == path.name.lower() for p in LAYERS.glob("*.json")):
            parser.error("A layer with this name already exists. Edit it instead.")
        new = (path, {
            "name": name, "domain": "enterprise-attack", "versions": versions,
            "description": "Analyst-supplied hunt mapping; not confirmed compromise.",
            "techniques": [
                {"techniqueID": tid.upper(), "score": 10, "enabled": True,
                 "comment": "Mapped in " + name + "; not proof of compromise.",
                 "links": [{"label": "Hunt report", "url": args.reference}]
                 if args.reference else []}
                for tid in sorted({tid.upper() for tid in ids})
            ],
        })
        cases.append(new)
        cases.sort(key=lambda entry: entry[0])

    # Step 7: Validate and group the techniques.
    # Reject duplicate hunt names, mismatched versions and invalid identifier formats.
    # Group each exact technique once per hunt so duplicate entries do not inflate scores.
    matches = defaultdict(dict)
    seen = set()
    for path, case in cases:
        name = case["name"].strip()
        key = name.casefold()
        if not name or key in seen:
            parser.error(f"Duplicate or empty hunt name: {path.name}")
        seen.add(key)
        if (case["domain"] != "enterprise-attack" or
                case["versions"]["attack"] != versions["attack"] or
                case["versions"]["layer"] != versions["layer"]):
            parser.error(f"Different ATT&CK domain or version: {path.name}")
        mapped = set()
        for technique in case["techniques"]:
            if not technique.get("enabled", True) or "score" not in technique:
                continue
            tid = technique["techniqueID"]
            if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", tid) or technique["score"] != 10:
                parser.error(f"Invalid technique ID or score in {path.name}: {tid}")
            mapped.add(tid)
            matches[tid].setdefault(name, []).append(technique)
        if not mapped:
            parser.error(f"No scored techniques in {path.name}.")

    # Step 8: Calculate the correlation scores and retain supporting evidence.
    # Each mapped hunt adds 10 points; shared techniques get a higher score.
    techniques = []
    for tid, hunts in sorted(matches.items()):
        count = len(hunts)
        notes, links = [], []
        for name, rows in hunts.items():
            for row in rows:
                note = f"{name}: {row.get('comment') or 'Mapped in this hunt.'}"
                if note not in notes:
                    notes.append(note)
                for link in row.get("links", []):
                    if link not in links:
                        links.append(link)
        techniques.append({
            "techniqueID": tid, "score": count * 10, "enabled": True,
            "color": COLORS[min(count, 4) - 1], "comment": "\n".join(notes),
            "metadata": [{"name": "Mapped hunts", "value": str(count)}],
            "links": links,
        })

    # Step 9: Build one color-coded Enterprise Navigator layer.
    # Include the legend, technique labels and all included hunt names.
    combined = {
        "name": f"Combined proactive threat hunts — {len(cases)} threat cases",
        "domain": "enterprise-attack", "versions": versions,
        "description": "10 points per mapped hunt. Frequency is not severity or proof of compromise.",
        "sorting": 3, "techniques": techniques,
        "layout": {"layout": "side", "showID": True, "showName": True,
                   "expandedSubtechniques": "annotated", "showAggregateScores": False},
        "legendItems": [
            {"label": label, "color": color}
            for label, color in zip(
                ["10: 1 hunt", "20: 2 hunts", "30: 3 hunts", "40+: 4 or more hunts"], COLORS)
        ],
        "metadata": [{"name": "Included hunts", "value": ", ".join(c["name"] for _, c in cases)}],
    }

    # Step 10: Save the updated layers and print the results.
    # The original published combined layer remains unchanged.
    if new:
        save(*new)
    save(OUTPUT, combined)
    print(f"{len(cases)} hunts | {len(techniques)} unique techniques")
    print("Highest overlap:", max(t["score"] for t in techniques) // 10, "hunts")
    print(f"Navigator layer: {OUTPUT}")


# Step 11: Run the workflow when the script is executed directly.
if __name__ == "__main__":
    main()
