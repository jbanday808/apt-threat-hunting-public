"""Build a read-only handoff from explicitly synthetic, normalized SOC events."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

SOURCES = {"identity", "mail", "endpoint", "cloud", "dlp"}
ACTIONS = {
    "signin_success": "identity",
    "mail_rule_created": "mail",
    "endpoint_process_observed": "endpoint",
    "cloud_access_observed": "cloud",
    "dlp_alert": "dlp",
}


def utc(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.utcoffset() is None:
        raise ValueError("Timestamp must include its UTC offset")
    return dt.astimezone(timezone.utc)


def summarize(case):
    if case.get("synthetic") is not True:
        raise ValueError("This exercise accepts synthetic data only")
    coverage = case["coverage"]
    if not set(coverage) <= SOURCES or any(v not in {"checked", "unavailable"} for v in coverage.values()):
        raise ValueError("Invalid coverage status")
    alert, review = (utc(case[key]) for key in ("alert_at", "review_started_at"))
    if review < alert:
        raise ValueError("Review cannot start before the alert")
    events = sorted(case["events"], key=lambda e: (utc(e["time"]), e["id"]))
    seen = {}
    related = []
    for event in events:
        if ACTIONS.get(event["action"]) != event["source"] or coverage.get(event["source"]) != "checked":
            raise ValueError("Event source or coverage is inconsistent")
        if utc(event["time"]) > review:
            raise ValueError("Event time is after review start")
        if event["id"] in seen:
            if seen[event["id"]] != event:
                raise ValueError("Conflicting records share an event ID")
            continue
        seen[event["id"]] = event
        if event["subject"] == case["subject"]:
            related.append(event)
    categories = {e["action"] for e in related}
    if {"signin_success", "mail_rule_created"} <= categories:
        next_step = "Priority human review: verify session linkage and rule authorization."
    else:
        next_step = "Human review: obtain corroborating evidence before closure."
    latency = (review - alert).total_seconds() / 60
    return {
        "case_id": case["case_id"],
        "review_started_after_minutes": latency,
        "review_started_within_30_minutes": latency <= 30,
        "sources_unavailable_or_unchecked": sorted(s for s in SOURCES if coverage.get(s) != "checked"),
        "same_subject_events": related,
        "next_step": next_step,
        "state_changes_performed": [],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(summarize(json.loads(args.fixture.read_text(encoding="utf-8"))), indent=2))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(2, f"Invalid fixture: {exc}\n")


if __name__ == "__main__":
    main()
