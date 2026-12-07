import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "zeek/synthetic"


def inventory(campaign, fmt):
    return subprocess.check_output(
        [sys.executable, ROOT / "iocs/prepare.py", campaign, "--format", fmt], text=True
    )


def hunt(pack, paths, start=1767268800, end=1767268805):
    with tempfile.TemporaryDirectory() as work:
        intel = Path(work) / "iocs.json"
        intel.write_text(inventory(pack, "json"))
        result = subprocess.check_output(
            ["jq", "-c", "--slurpfile", "intel", intel, "--arg", "sensor", "TRAINING_SENSOR",
             "--argjson", "start", str(start), "--argjson", "end", str(end),
             "-f", ROOT / "zeek/hunt.jq", *paths], text=True
        )
    return [json.loads(line) for line in result.splitlines()]


class HuntControls(unittest.TestCase):
    def test_no_campaign_crossover_or_dropped_indicators(self):
        for campaign, counts in [("poisoned-source", (6, 3, 9)), ("captivecrunch", (7, 8, 2))]:
            with self.subTest(campaign=campaign):
                rows = list(csv.DictReader(io.StringIO(inventory(campaign, "csv"))))
                self.assertEqual(rows, json.loads(inventory(campaign, "json")))
                self.assertEqual(Counter(r["type"] for r in rows), dict(zip(("domain", "ipv4", "sha256"), counts)))
                self.assertTrue(all(r["campaign"] == campaign and r["source_url"] for r in rows))
                self.assertEqual(hunt(campaign, sorted(SAMPLES.glob("*.log"))), [])

    def test_evidence_belongs_to_the_right_records(self):
        rows = hunt("training", sorted(SAMPLES.glob("*.log")))
        by_field = {}
        for row in rows:
            by_field.setdefault(row["field"], []).append(row["uid"])
        self.assertEqual(by_field, {
            "dns.query": ["CDnsA01", "CDnsB01"], "dns.answer": ["CDnsA01", "CDnsB01", "CDnsB02"],
            "conn.responder": ["CTlsA01", "CHttpB01"], "ssl.sni": ["CTlsA01"], "files.sha256": ["CHttpB01"],
        })
        self.assertEqual([r["fuid"] for r in rows if r["type"] == "sha256"], ["FStatus01"])

    def test_exact_host_normalization_and_exclusive_end(self):
        with tempfile.TemporaryDirectory() as work:
            http = Path(work) / "http.log"
            cases = [(1, "PORTAL.TRAVEL.EXAMPLE.:80"), (2, "not-portal.travel.example"),
                     (3, "portal.travel.example.unrelated.example"), (4, "portal.travel.example")]
            http.write_text("\n".join(json.dumps({"ts": ts, "host": host}) for ts, host in cases))
            self.assertEqual([r["ts"] for r in hunt("training", [http], 1, 4)], [1])


if __name__ == "__main__":
    unittest.main()
