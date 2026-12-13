"""Summarize the first recorded source observations for one saved Ravel inventory."""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path


def summarize(reports):
    inventory = None
    observations = {}
    untimed = 0
    for report in reports:
        digest = report["inventoryDigest"]
        if not digest or (inventory is not None and inventory != digest):
            raise ValueError("reports must use the same saved inventory")
        inventory = digest
        for finding in report["findings"]:
            for e in finding["evidence"]:
                checked = e.get("observedAt")
                if not checked:
                    untimed += 1
                    continue
                stamp = datetime.fromisoformat(checked.replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    raise ValueError("observedAt must include a timezone")
                key = (finding["componentId"], e["source"], e.get("publisher", ""), e["id"])
                if key not in observations:
                    observations[key] = {"ids": set(), "first": (stamp, checked), "publications": set()}
                item = observations[key]
                item["first"] = min(item["first"], (stamp, checked))
                item["ids"].add(finding["id"])
                if e.get("publishedAt"):
                    item["publications"].add(e["publishedAt"])

    rows = []
    for (component, source, publisher, record), item in sorted(observations.items()):
        rows.append({
            "componentId": component, "source": source, "publisher": publisher,
            "recordId": record, "findingIds": sorted(item["ids"]),
            "reportedPublicationTimes": sorted(item["publications"]),
            "firstObservedAt": item["first"][1],
        })
    return {"inventoryDigest": inventory, "untimedEvidenceRows": untimed, "observations": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path, help="ravel vuln JSON reports")
    args = parser.parse_args()
    try:
        summary = summarize(json.loads(path.read_bytes()) for path in args.reports)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"advisory observations: {exc}\n")
    json.dump(summary, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
