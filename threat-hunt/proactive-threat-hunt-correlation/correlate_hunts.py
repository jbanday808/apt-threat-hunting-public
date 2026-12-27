#!/usr/bin/env python3
"""Correlate completed proactive threat hunt layers for ATT&CK Navigator."""

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LAYERS = ROOT / "layers"
OUTPUT = ROOT / "Combined_Threat_Hunts.generated.json"
# These two portfolio exercises are training controls, not threat hunts.
EXCLUDE = {"defender-email-awareness.json", "soc-escalation.json"}
COLORS = ["#f16b6b", "#ffb75f", "#f4df6c", "#8bd36c"]


def save(path, data):
    # Replace a file only after the complete result has been written.
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temp.replace(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--add", nargs="+", metavar="VALUE",
                        help='New hunt name followed by mapped technique IDs')
    parser.add_argument("--reference", help="Optional public hunt report URL")
    args = parser.parse_args()

    # Read only individual completed hunt layers, never a combined layer.
    files = [p for p in sorted(LAYERS.glob("*.json")) if p.name not in EXCLUDE]
    cases = [(p, json.loads(p.read_text(encoding="utf-8-sig"))) for p in files]
    if not cases:
        parser.error("No completed hunt layers found in layers/.")

    versions = cases[0][1]["versions"]
    if args.reference and (not args.add or not args.reference.startswith("https://")):
        parser.error("--reference requires --add and an HTTPS report URL.")

    # Optional: create an individual scored layer from the new hunt's final mapping.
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

    # Count each exact technique once per completed hunt, retaining notes and links.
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

    # Build one color-coded Enterprise layer regardless of the number of hunts.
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

    if new:
        save(*new)
    save(OUTPUT, combined)
    print(f"{len(cases)} hunts | {len(techniques)} unique techniques")
    print("Highest overlap:", max(t["score"] for t in techniques) // 10, "hunts")
    print(f"Navigator layer: {OUTPUT}")


if __name__ == "__main__":
    main()
