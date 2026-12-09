"""Analyze a ring experiment: timestamped Type-2 NLRIs + queues/routes + probes.

Requires the v4 analyze_mobility.py, which provides per-NLRI PDML parsing.
Usage: python3 analyze_ring.py mobility_results/ring_... [bin_seconds]
"""
import csv
from collections import Counter
import json
import math
from pathlib import Path
import sys

from analyze_mobility import decode_capture
from audit_stress import audit


def rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def write(path, data, columns):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        w.writerows(data)


def as_float(value, default=None):
    try:
        return float(value)
    except (ValueError, TypeError):
        return default


def main(folder, bin_seconds=0.1, reuse_events=False):
    folder = Path(folder)
    if bin_seconds <= 0:
        raise ValueError("bin_seconds must be > 0")
    manifest = json.loads((folder / "capture_manifest.json").read_text())
    meta = json.loads((folder / "ring_metadata.json").read_text())
    cycles = rows(folder / "cycle_events.csv")
    fabric = rows(folder / "fabric_samples.csv")
    if not fabric:
        raise ValueError("No fabric samples; inspect observation_status.json")

    decoded = []
    if reuse_events:
        decoded = rows(folder / "ring_bgp_type2_events.csv")
    else:
        for capture in manifest["captures"]:
            for event in decode_capture(folder, capture):
                event["receiver_router"] = capture.get("receiver_router", "")
                event["capture_node"] = capture.get("capture_node", capture["source_router"])
                decoded.append(event)
    if not decoded:
        raise ValueError("No Type-2 NLRI decoded in PCAPs")
    decoded.sort(key=lambda row: float(row["timestamp_epoch"]))
    for event in decoded:
        event.setdefault("receiver_router", "")
        event.setdefault("capture_node", event["source_router"])
    active_macs = {m.lower() for m in meta["identity_assignment_after_test"]["identity_mac"].values()}
    # The legacy decoder labels just host11 as a robot; correct ring-specific labels.
    for event in decoded:
        event["robot_identity"] = int(event["mac"].lower() in active_macs)
        event["classification"] = "robot_" + event["origin_class"] if event["robot_identity"] else "other_mac"
    write(folder / "ring_bgp_type2_events.csv", decoded, list(decoded[0]))
    start = float(manifest["started_epoch"])
    end = float(meta["end_epoch"])
    bins = max(1, math.ceil((end - start) / bin_seconds))
    counts = [Counter() for _ in range(bins)]
    for event in decoded:
        ts = float(event["timestamp_epoch"])
        if not (start <= ts <= end):
            continue
        idx = min(bins - 1, int((ts - start) / bin_seconds))
        kind = event["event_type"]
        if event.get("direction") == "inbound":
            if event["mac"].lower() in active_macs:
                counts[idx]["robot_ingress_" + kind] += 1
            continue
        counts[idx][kind] += 1
        if event["mac"] in active_macs:
            counts[idx]["robot_" + kind] += 1
            if event["source_router"] in ("leaf1","leaf2","leaf3","leaf4"):
                counts[idx]["robot_origin_leaf_outbound_" + kind] += 1
            counts[idx]["robot_" + event["origin_class"] + "_" + kind] += 1

    probes = []
    for ip in manifest["probe_ips"]:
        probe_file = folder / ("controller_probe_" + ip + ".csv")
        if not probe_file.exists():
            raise RuntimeError("Missing probe log: " + str(probe_file))
        for probe in rows(probe_file):
            probe["robot_ip"] = ip
            probes.append(probe)
    probes.sort(key=lambda p: float(p["probe_start_epoch"]))
    all_probes = [Counter() for _ in range(bins)]
    for probe in probes:
        ts = float(probe["probe_start_epoch"])
        if start <= ts <= end:
            idx = min(bins - 1, int((ts - start) / bin_seconds))
            all_probes[idx]["sent"] += 1
            all_probes[idx]["failed"] += (1 - int(probe["success"]))

    per_bin_fabric = [[] for _ in range(bins)]
    per_bin_queue = [[] for _ in range(bins)]
    route_columns = ["{}_type2_prefix_count".format(leaf)
                     for leaf in ("leaf1", "leaf2", "leaf3", "leaf4", "leaf5")
                     if "{}_type2_prefix_count".format(leaf) in fabric[0]]
    route_keys = route_columns + ["leaf5_total_evpn_prefix_count"]
    route_bins = [{key: "" for key in route_keys} for _ in range(bins)]
    def index(ts):
        return min(bins-1, int((ts-start)/bin_seconds)) if ts is not None and start<=ts<=end else None
    for sample in fabric:
        ts = as_float(sample.get("timestamp_epoch"))
        i = index(ts)
        if i is not None: per_bin_fabric[i].append(sample)
        for key in route_keys:
            i = index(as_float(sample.get(key+"_end_epoch"), ts))
            if i is not None and sample.get(key, "") != "":
                route_bins[i][key] = sample[key]
    queue_path = folder / "tcp_queue_samples.csv"
    queue_data = rows(queue_path) if queue_path.is_file() else fabric
    for sample in queue_data:
        qi = index(as_float(sample.get("queue_end_epoch"), as_float(sample.get("timestamp_epoch"))))
        if qi is not None and as_float(sample.get("bgp_tcp_established_sockets"), 0)>0:
            per_bin_queue[qi].append(sample)
    result = []
    running_adv = running_wd = 0
    for idx, count in enumerate(counts):
        running_adv += count["advertisement"]
        running_wd += count["withdrawal"]
        samples = per_bin_fabric[idx]
        current_routes = route_bins[idx]
        qs = per_bin_queue[idx]
        qsend = max((int(s["bgp_tcp_sendq_bytes_total"]) for s in qs if s.get("bgp_tcp_sendq_bytes_total") not in (None,"")), default="")
        qrecv = max((int(s["bgp_tcp_recvq_bytes_total"]) for s in qs if s.get("bgp_tcp_recvq_bytes_total") not in (None,"")), default="")
        sample_count = len(samples)
        p = all_probes[idx]
        row = {
            "time_seconds": round((idx + 0.5) * bin_seconds, 6),
            "advertisements": count["advertisement"],
            "withdrawals": count["withdrawal"],
            "advertisements_cumulative": running_adv,
            "withdrawals_cumulative": running_wd,
            "robot_advertisements": count["robot_advertisement"],
            "robot_ingress_advertisements": count["robot_ingress_advertisement"],
            "robot_origin_leaf_outbound_advertisements": count["robot_origin_leaf_outbound_advertisement"],
            "robot_origin_leaf_outbound_withdrawals": count["robot_origin_leaf_outbound_withdrawal"],
            "robot_ingress_withdrawals": count["robot_ingress_withdrawal"],
            "robot_withdrawals": count["robot_withdrawal"],
            "robot_local_advertisements": count["robot_local_origin_advertisement"],
            "robot_local_withdrawals": count["robot_local_origin_withdrawal"],
            "robot_propagated_advertisements": count["robot_propagated_advertisement"],
            "robot_propagated_withdrawals": count["robot_propagated_withdrawal"],
            "leaf5_total_evpn_prefix_count": current_routes["leaf5_total_evpn_prefix_count"],
            "bgp_tcp_sendq_max_bytes": qsend,
            "bgp_tcp_recvq_max_bytes": qrecv,
            "fabric_samples_in_bin": sample_count,
            "queue_samples_in_bin": len(qs),
            "probes_sent": p["sent"],
            "probes_failed": p["failed"],
            "probe_loss_pct": "" if not p["sent"] else round(100 * p["failed"] / p["sent"], 2),
        }
        row.update({key: current_routes[key] for key in route_columns})
        result.append(row)
    write(folder / "ring_timeseries.csv", result, list(result[0]))

    cycle_stats = []
    for i, c in enumerate(cycles):
        lo = as_float(c.get("start_epoch"))
        if lo is None:
            continue
        hi = as_float(cycles[i+1].get("start_epoch"), end) if i+1 < len(cycles) else end
        interval_events = [e for e in decoded if e.get("direction") != "inbound" and lo <= float(e["timestamp_epoch"]) < hi]
        interval_probes = [p for p in probes if lo <= float(p["probe_start_epoch"]) < hi]
        r = dict(c)
        # Keep MAC-only and MAC/IP separate: MAC-only routes can continue to
        # move even when IP-binding learning fails.  NLRI are per captured
        # link, not unique robot routes.
        for binding, title in (("mac_ip", "macip"), ("mac_only", "maconly")):
            for event_type, suffix in (("advertisement", "advertisements"),
                                       ("withdrawal", "withdrawals")):
                r["robot_{}_{}".format(title, suffix)] = sum(
                    e["mac"] in active_macs and e.get("ip_binding") == binding
                    and e["event_type"] == event_type for e in interval_events)
        r.update({
            "observed_type2_advertisements": sum(e["event_type"] == "advertisement" for e in interval_events),
            "observed_type2_withdrawals": sum(e["event_type"] == "withdrawal" for e in interval_events),
            "observed_robot_type2_advertisements": sum(e["event_type"] == "advertisement" and e["mac"] in active_macs for e in interval_events),
            "observed_robot_type2_withdrawals": sum(e["event_type"] == "withdrawal" and e["mac"] in active_macs for e in interval_events),
            "probes": len(interval_probes),
            "failed_probes": sum(not int(p["success"]) for p in interval_probes),
            "loss_pct": "" if not interval_probes else round(100 * sum(not int(p["success"]) for p in interval_probes) / len(interval_probes), 2),
        })
        cycle_stats.append(r)
    if cycle_stats:
        write(folder / "ring_cycle_summary.csv", cycle_stats, list(cycle_stats[0]))

    stats = {
        "bin_seconds": bin_seconds,
        "monitored_links": len(manifest["captures"]),
        "capture_scope": manifest["scope"],
        "all_type2_advertisements": sum(e["event_type"] == "advertisement" and e.get("direction") != "inbound" for e in decoded),
        "all_type2_withdrawals": sum(e["event_type"] == "withdrawal" and e.get("direction") != "inbound" for e in decoded),
        "moving_robot_nlri": sum(e["mac"] in active_macs and e.get("direction") != "inbound" for e in decoded),
        "moving_robot_ingress_nlri": sum(e["mac"] in active_macs and e.get("direction") == "inbound" for e in decoded),
        "count_scope_note": "Legacy totals exclude inbound observations; ingress counts are separate.",
        "probe_total": len(probes),
        "probe_failures": sum(not int(p["success"]) for p in probes),
        "samples": len(fabric),
        "requested_T_seconds": meta["requested_T_seconds"],
        "completed_cycles": meta["cycles_completed"],
        "completed_robot_movements": meta["completed_robot_movements"],
        "post_move_action": meta.get("post_move_action", "legacy_unspecified"),
        "warning": "Per-cycle event windows are not exact causal attribution when updates are delayed across cycles",
    }
    (folder / "ring_analysis_summary.json").write_text(json.dumps(stats, indent=2))
    print("Created ring_timeseries.csv, ring_cycle_summary.csv, ring_bgp_type2_events.csv")
    print(json.dumps(stats, indent=2))
    audit(folder)
    from endpoint_audit import audit_endpoints
    audit_endpoints(folder)


if __name__ == "__main__":
    args = sys.argv[1:]
    reuse = "--reuse-events" in args
    args = [a for a in args if a != "--reuse-events"]
    if len(args) not in (1, 2):
        raise SystemExit("Usage: python3 analyze_ring.py <ring-folder> [bin_seconds] [--reuse-events]")
    main(args[0], float(args[1]) if len(args) == 2 else 0.1, reuse_events=reuse)
