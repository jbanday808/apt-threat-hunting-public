import copy
import json
import unittest
from pathlib import Path

from triage import summarize


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.fixture = json.loads(Path(__file__).with_name("fixture.json").read_text())

    def test_example(self):
        result = summarize(self.fixture)
        self.assertEqual(result["review_started_after_minutes"], 12)
        self.assertTrue(result["review_started_within_30_minutes"])
        self.assertEqual(result["sources_unavailable_or_unchecked"], ["cloud"])
        self.assertEqual([e["id"] for e in result["same_subject_events"]], ["id-01", "mail-02"])
        self.assertTrue(result["next_step"].startswith("Priority human review"))
        self.assertEqual(result["state_changes_performed"], [])

    def test_missing_mail_requires_human_review(self):
        self.fixture["coverage"]["mail"] = "unavailable"
        self.fixture["events"] = [e for e in self.fixture["events"] if e["source"] != "mail"]
        result = summarize(self.fixture)
        self.assertIn("mail", result["sources_unavailable_or_unchecked"])
        self.assertIn("before closure", result["next_step"])

    def test_unmarked_input_rejected(self):
        self.fixture["synthetic"] = False
        with self.assertRaises(ValueError):
            summarize(self.fixture)

    def test_duplicates_and_conflicts(self):
        same = copy.deepcopy(self.fixture["events"][0])
        self.fixture["events"].append(same)
        self.assertEqual(len(summarize(self.fixture)["same_subject_events"]), 2)
        same["subject"] = "different@example.invalid"
        with self.assertRaises(ValueError):
            summarize(self.fixture)

    def test_late_review(self):
        self.fixture["review_started_at"] = "2026-01-15T14:39:00Z"
        self.assertFalse(summarize(self.fixture)["review_started_within_30_minutes"])


if __name__ == "__main__":
    unittest.main()
