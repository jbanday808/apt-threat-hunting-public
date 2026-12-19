"""Prepare one repository IOC inventory for offline comparison or a SIEM lookup."""

import argparse
import csv
import ipaddress
import json
import re
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
PACKS = {
    "captivecrunch": HERE / "captivecrunch-iocs.csv",
    "poisoned-source": HERE / "poisoned-source-iocs.csv",
    "training": HERE.parent / "zeek/synthetic/training-iocs.csv",
}
COLUMNS = ("campaign", "type", "indicator", "context", "source_url")


def normalize(kind, raw):
    if not raw:
        raise ValueError("missing indicator value")
    value = raw.strip().lower().replace("[.]", ".")
    if kind == "ipv4":
        return str(ipaddress.IPv4Address(value))
    if kind == "sha256" and re.fullmatch(r"[a-f0-9]{64}", value):
        return value
    if kind == "domain":
        value = value.removesuffix(".")
        label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
        if len(value) <= 253 and re.fullmatch(rf"{label}(?:\.{label})+", value):
            return value
    raise ValueError(f"invalid {kind!r} indicator: {raw!r}")


def load_pack(campaign):
    rows = []
    seen = set()
    with PACKS[campaign].open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        for row in reader:
            try:
                kind = row["type"]
                value = normalize(kind, row["indicator_defanged"])
                context = row.get("context") or row.get("role")
                if not context:
                    raise ValueError("missing indicator context")
                if (kind, value) in seen:
                    raise ValueError(f"duplicate {kind} indicator: {value}")
                seen.add((kind, value))
                rows.append({"campaign": campaign, "type": kind, "indicator": value,
                             "context": context, "source_url": row["source_url"]})
            except (KeyError, ValueError) as error:
                raise ValueError(f"{source.name}:{reader.line_num}: {error}") from error
    if not rows:
        raise ValueError(f"{PACKS[campaign]}: empty inventory")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", choices=PACKS)
    parser.add_argument("--format", choices=("csv", "json"), default="csv")
    args = parser.parse_args()
    try:
        inventory = load_pack(args.campaign)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    if args.format == "json":
        print(json.dumps(inventory, indent=2))
    else:
        writer = csv.DictWriter(sys.stdout, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(inventory)
