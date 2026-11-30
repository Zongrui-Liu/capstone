#!/usr/bin/env python3
"""Print quick comparison for already-analyzed ring results (no network needed).

Usage: sudo -E python3 compare_post_move_modes.py mobility_results/ring_... [more...]
Run analyze_ring.py on each folder first.
"""
import csv
import json
import sys
from pathlib import Path


def read_csv(file):
    if not file.exists():
        return []
    with file.open(newline="") as f:
        return list(csv.DictReader(f))


def report(folder):
    meta = json.loads((folder / "ring_metadata.json").read_text())
    cycles = read_csv(folder / "ring_cycle_summary.csv")
    route_checks = read_csv(folder / "recovery_checks.csv")
    actions = read_csv(folder / "post_move_actions.csv")
    max_lag = max((float(c.get("schedule_lag_seconds") or 0) for c in cycles), default=0)
    per_cycle_macip = ",".join(c.get("robot_macip_advertisements", "?") for c in cycles)
    per_cycle_maconly = ",".join(c.get("robot_maconly_advertisements", "?") for c in cycles)
    final_correct = sum(r.get("leaf5_expected_vtep_match") == "1" for r in route_checks)
    nonzero = sum(r.get("exit_code") not in ("", "0") for r in actions)
    return [meta.get("post_move_action", "not_logged"), str(meta["robot_count"]),
            str(meta["cycles_completed"]), per_cycle_macip or "needs analysis",
            per_cycle_maconly or "needs analysis", "{}/{}".format(final_correct,len(route_checks)),
            "{:.3f}".format(max_lag), "{}/{}".format(nonzero,len(actions)), folder.name]


def main(paths):
    header = ["Mode", "Robots", "Cycles", "MAC/IP ads by cycle*", "MAC-only ads by cycle*",
              "Final correct routes", "Max lag (s)", "Nonzero action RC", "Result"]
    print(" | ".join(header))
    print(" | ".join(["---"]*len(header)))
    for path in paths:
        try:
            print(" | ".join(report(Path(path))))
        except Exception as exc:
            print("Error reading {}: {}".format(path, exc), file=sys.stderr)
    print("\n* NLRI occurrences on captured BGP links, not unique routes. "
          "Cycle windows may contain delayed updates from the prior cycle.")
    print("A nonzero arping exit status can mean no ARP reply; it does not alone "
          "prove the request was not transmitted. Check ARP PCAPs.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: compare_post_move_modes.py <result-dir> [<result-dir> ...]")
    main(sys.argv[1:])
