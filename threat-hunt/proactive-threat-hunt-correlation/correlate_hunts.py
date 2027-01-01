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
OUTPUT = ROOT / "navigator-layers" / "Combined_Threat_Hunts.generated.json"
SOC_LAYERS = ROOT / "soc-range" / "layers"
SOC_OUTPUT = ROOT / "navigator-layers" / "Combined_Threat_Hunts_and_SOC_Range.generated.json"
# These two portfolio exercises are training controls, not threat hunts.
EXCLUDE = {"defender-email-awareness.json", "soc-escalation.json"}
COLORS = ["#f16b6b", "#ffb75f", "#f4df6c", "#8bd36c"]


# Step 3: Define a safe file-saving function.
def save(path, data):
    # Write the complete result first, then replace the destination.
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)


# Optional workflow: correlate reviewed Defender training cases separately.
def correlate_defender_cases():
    """Summarize reviewed case references, not observed attacker executions."""
    folder = ROOT / "defender-cases-2-5"
    data = json.loads((folder / "case-mappings.json").read_text(encoding="utf-8"))
    catalog = data["techniques"]
    cases = data["cases"]
    seen = set()
    matches = defaultdict(list)
    unmapped = []
    for case in cases:
        case_id = case["case_id"]
        if case_id in seen:
            raise ValueError(f"Duplicate case ID: {case_id}")
        seen.add(case_id)
        mapped = set()
        for item in case["mappings"]:
            tid = item["technique_id"]
            if tid not in catalog or not re.fullmatch(r"T\d{4}(?:\.\d{3})?", tid):
                raise ValueError(f"Unreviewed technique ID: {tid}")
            if item["status"] not in {"review_lead", "training_analogy"}:
                raise ValueError("This lab review accepts only non-confirmed mappings.")
            if tid in mapped:
                raise ValueError(f"Duplicate technique in Case {case_id}: {tid}")
            mapped.add(tid)
            matches[tid].append((case, item))
        if not mapped:
            unmapped.append(str(case_id))

    techniques = []
    for tid, entries in sorted(matches.items()):
        links = [{"label": "MITRE ATT&CK reference", "url": catalog[tid]["reference"]}]
        notes = []
        for case, item in entries:
            notes.append(f"Case {case['case_id']} [{item['status']}]: {item['evidence']}")
            links.append({"label": f"Case {case['case_id']} report", "url": case["report"]})
            if item.get("reference"):
                links.append({"label": "Training mapping", "url": item["reference"]})
        count = len(entries)
        techniques.append({
            "techniqueID": tid, "score": count * 10, "enabled": True,
            "color": COLORS[min(count, 4) - 1], "comment": "\n".join(notes),
            "metadata": [{"name": "Case references (not executions)", "value": str(count)},
                         {"name": "Evidence status", "value": "Unconfirmed; review only"}],
            "links": links,
        })
    layer = {
        "name": "Defender Cases 2–5 — review leads and training analogies",
        "domain": "enterprise-attack", "versions": data["versions"],
        "description": "10 points per case reference. No confirmed adversary executions. "
                       "Scores are review frequency, not risk, severity or detection coverage.",
        "sorting": 3, "techniques": techniques,
        "layout": {"layout": "side", "showID": True, "showName": True,
                   "expandedSubtechniques": "annotated", "showAggregateScores": False},
        "legendItems": [{"label": f"{i * 10}: {i} case reference(s)" if i < 4
                         else "40+: 4 or more case references", "color": color}
                        for i, color in enumerate(COLORS, 1)],
        "metadata": [
            {"name": "Reviewed cases", "value": ", ".join(str(i) for i in sorted(seen))},
            {"name": "Unmapped cases", "value": ", ".join(unmapped) or "None"},
            {"name": "Confirmed adversary executions", "value": "0"},
        ],
    }
    output = folder / "Combined_Defender_Review.generated.json"
    save(output, layer)
    print(f"{len(cases)} cases | {len(techniques)} review techniques | 0 confirmed executions")
    print("Highest review overlap:", max((len(entries) for entries in matches.values()), default=0), "cases")
    print("Unmapped cases:", ", ".join(unmapped) or "None")
    print(f"Navigator layer: {output}")


def main():
    # Step 4: Read the analyst's command-line inputs.
    # Accept a new hunt name, technique identifiers and an optional report link.
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--add", nargs="+", metavar="VALUE",
                        help='New hunt name followed by mapped technique IDs')
    parser.add_argument("--reference", help="Optional public hunt report URL")
    parser.add_argument("--defender-cases", action="store_true",
                        help="Generate a separate offline Defender case review layer")
    parser.add_argument("--soc-cases", "--include-soc-range", dest="soc_cases",
                        action="store_true",
                        help="Generate a separate combined view of proactive hunts and SOC Range incident cases")
    args = parser.parse_args()
    if args.defender_cases and args.soc_cases:
        parser.error("--defender-cases and --soc-cases are separate review modes.")
    if args.soc_cases and (args.add or args.reference):
        parser.error("--soc-cases cannot be combined with --add or --reference.")
    if args.defender_cases:
        if args.add or args.reference:
            parser.error("--defender-cases cannot be combined with --add or --reference.")
        try:
            correlate_defender_cases()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(str(exc))
        return

    # Step 5: Load the completed hunt layers.
    # Exclude the two training-only controls; keep combined files outside layers/.
    files = [p for p in sorted(LAYERS.glob("*.json")) if p.name not in EXCLUDE]
    cases = [(p, json.loads(p.read_text(encoding="utf-8-sig"))) for p in files]
    if not cases:
        parser.error("No completed hunt layers found in layers/.")

    versions = cases[0][1]["versions"]
    proactive_count = len(cases)
    soc_names = []
    if args.soc_cases:
        soc_files = sorted(SOC_LAYERS.glob("*.json"))
        if not soc_files:
            parser.error("No reviewed SOC Range case layers found in soc-range/layers/.")
        try:
            for path in soc_files:
                case = json.loads(path.read_text(encoding="utf-8-sig"))
                # Keep the lab evidence status explicit on every scored technique.
                if any(not row.get("comment") or not row.get("links")
                       for row in case["techniques"] if row.get("enabled", True)):
                    raise ValueError(f"Missing SOC Range evidence comment or reference: {path.name}")
                soc_names.append(case["name"])
                cases.append((path, case))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(str(exc))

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
            "metadata": [{"name": "Mapped investigations" if args.soc_cases else "Mapped hunts",
                          "value": str(count)}],
            "links": links,
        })

    # Step 9: Build one color-coded Enterprise Navigator layer.
    # Include the legend, technique labels and all included hunt names.
    unit = "case" if args.soc_cases else "hunt"
    combined = {
        "name": (f"Combined threat hunts and SOC Range — {len(cases)} investigations"
                 if args.soc_cases else f"Combined proactive threat hunts — {len(cases)} threat cases"),
        "domain": "enterprise-attack", "versions": versions,
        "description": ("10 points per mapped investigation. SOC Range is simulated incident response; "
                        "read the evidence status in each case comment. Frequency is not severity, "
                        "detection coverage, or proof of compromise."
                        if args.soc_cases else
                        "10 points per mapped hunt. Frequency is not severity or proof of compromise."),
        "sorting": 3, "techniques": techniques,
        "layout": {"layout": "side", "showID": True, "showName": True,
                   "expandedSubtechniques": "annotated", "showAggregateScores": False},
        "legendItems": [
            {"label": label, "color": color}
            for label, color in zip(
                [f"10: 1 {unit}", f"20: 2 {unit}s", f"30: 3 {unit}s",
                 f"40+: 4 or more {unit}s"], COLORS)
        ],
        "metadata": [{"name": "Included investigations" if args.soc_cases else "Included hunts",
                      "value": ", ".join(c["name"] for _, c in cases)}],
    }

    # Step 10: Save the updated layers and print the results.
    # The original published combined layer remains unchanged.
    if new:
        save(*new)
    output = SOC_OUTPUT if args.soc_cases else OUTPUT
    if args.soc_cases:
        combined["metadata"].extend([
            {"name": "Proactive hunts", "value": str(proactive_count)},
            {"name": "SOC Range case(s)", "value": ", ".join(soc_names)},
            {"name": "Scope", "value": "Simulated response mappings and proactive hunt references; no production compromise claim"},
        ])
    output.parent.mkdir(parents=True, exist_ok=True)
    save(output, combined)
    plural = "investigations" if args.soc_cases else "hunts"
    print(f"{len(cases)} {plural} | {len(techniques)} unique techniques")
    print("Highest overlap:", max(t["score"] for t in techniques) // 10, plural)
    print(f"Navigator layer: {output}")


# Step 11: Run the workflow when the script is executed directly.
if __name__ == "__main__":
    main()
