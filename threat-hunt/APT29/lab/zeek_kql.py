"""Print a standalone Sentinel training query using only the bundled fictional records."""

import argparse
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
QUERIES = {"11": "coverage", "12": "ioc-matches", "13": "evidence-pivot"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query", choices=QUERIES)
    number = parser.parse_args().query
    records = []
    for path in sorted((ROOT / "zeek/synthetic").glob("*.log")):
        for line in path.read_text().splitlines():
            records.append(f'{json.dumps(path.stem)},dynamic({json.dumps(json.loads(line))})')
    print("let Zeek_CL = datatable(LogType:string, Event:dynamic)[")
    print(",\n".join(records))
    print('] | extend TimeGenerated=unixtime_seconds_todatetime(todouble(Event.ts)), Sensor="TRAINING_SENSOR";')
    if number == "12":
        pack = subprocess.check_output(
            [sys.executable, ROOT / "iocs/prepare.py", "training", "--format", "json"], text=True
        )
        print("let _GetWatchlist=(alias:string){datatable(campaign:string,['type']:string,indicator:string,context:string)[")
        print(",\n".join(",".join(json.dumps(row[k]) for k in ("campaign", "type", "indicator", "context"))
                         for row in json.loads(pack)))
        print('] | where alias == "apt29_hunt_iocs"};')
    print((ROOT.parents[1] / f"detection-engineering/APT29/queries/{number}-zeek-{QUERIES[number]}.kql").read_text(), end="")


if __name__ == "__main__":
    main()
