"""Nonblocking, read-only per-cycle checks for the Capstone ring experiment.

The hot path only enqueues the just-completed identity assignment. A worker
queries the controller's FRR RIB and the four access leaves' kernel neighbor
tables. No pings, ARP injection, FDB changes or route changes are performed.

The recorded snapshot epoch is important: a check which overlaps a later cycle
must not be treated as an authoritative state for the previous cycle.
"""
import csv
import json
import re
from pathlib import Path
from queue import Queue
import threading
import time

ROBOT_LEAVES = ("leaf1", "leaf2", "leaf3", "leaf4")
VTEPS = {"10.0.0.1": "leaf1", "10.0.0.2": "leaf2",
         "10.0.0.3": "leaf3", "10.0.0.4": "leaf4"}

CHECK_COLUMNS = (
    "cycle", "movement_completed_epoch", "snapshot_started_epoch",
    "snapshot_finished_epoch", "crossed_next_cycle", "robot_ip", "robot_mac",
    "expected_leaf", "expected_access_host", "local_neighbor_status",
    "local_neighbor_mac", "local_neighbor_state", "leaf5_route_status",
    "leaf5_bgp_route_present", "leaf5_observed_vteps", "leaf5_expected_vtep_match",
    "snapshot_error",
)


def _save_csv(path, rows, columns):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def check_route(routes, prefix, expected_leaf):
    """Classify selected BGP /32 VRF routes without assuming route JSON shape.

    A nonempty, unrecognized nexthop must remain 'unknown' (not a failure).
    Multiple distinct VTEPs remain ambiguous, not a successful match.
    """
    if not isinstance(routes, dict):
        return "unknown", "", "", ""
    entries = routes.get(prefix)
    if entries is None:
        # A VRF-nested/otherwise unfamiliar JSON schema is NOT proof that
        # the host route is missing. FRR releases can differ here.
        if not any(re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", str(k))
                   for k in routes):
            return "unknown", "", "", ""
        return "missing", 0, "", 0
    if not isinstance(entries, list):
        return "unknown", "", "", ""
    bgp = [r for r in entries if isinstance(r, dict) and r.get("protocol") == "bgp"]
    if not bgp:
        return "missing", 0, "", 0
    active = [r for r in bgp if r.get("selected") is True]
    considered = active if active else bgp
    hops = set()
    for route in considered:
        for next_hop in route.get("nexthops", []):
            if isinstance(next_hop, dict):
                ip = next_hop.get("ip") or next_hop.get("gateway")
                if ip in VTEPS:
                    hops.add(ip)
    observed = ";".join(sorted(hops))
    if not hops:
        return "unknown", 1, "", ""
    if len(hops) > 1:
        return "ambiguous", 1, observed, ""
    expected_ip = next((ip for ip, leaf in VTEPS.items() if leaf == expected_leaf), None)
    if hops == {expected_ip}:
        return "matched", 1, observed, 1
    return "wrong_vtep", 1, observed, 0


def check_neighbor(raw_neighbors, ip, mac):
    if not isinstance(raw_neighbors, list):
        return "unknown", "", ""
    neighbors = [n for n in raw_neighbors if isinstance(n, dict)
                 and n.get("dst") == ip]
    if not neighbors:
        return "missing", "", ""
    observed = (neighbors[0].get("lladdr") or "").lower()
    state = neighbors[0].get("state", "")
    if isinstance(state, list):
        state = ";".join(state)
    if not observed:
        return "incomplete", "", state
    if observed != mac.lower():
        return "wrong_mac", observed, state
    return "matched", observed, state


class CycleRouteAudit:
    def __init__(self, tgen, folder, capture_zebra_arp=False):
        self.tgen = tgen
        self.folder = Path(folder)
        self.capture_zebra_arp = capture_zebra_arp
        self.queue = Queue()
        self.rows = []
        self.errors = []
        self.worker = None

    def __enter__(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        self.worker = threading.Thread(target=self._work, name="ring-route-audit",
                                       daemon=True)
        self.worker.start()
        return self

    def enqueue(self, cycle, assignment, movement_completed_epoch):
        """Safe in the timed mobility path: queue insertion only."""
        immutable = {slot: tuple(pair) for slot, pair in assignment.items()}
        self.queue.put_nowait((cycle, immutable, movement_completed_epoch))

    def _work(self):
        while True:
            item = self.queue.get()
            if item is None:
                self.queue.task_done()
                return
            cycle, assignment, movement_epoch = item
            t0 = time.time()
            errors = []
            routes = None
            neighbors = {}
            try:
                routes = self.tgen.gears["leaf5"].vtysh_cmd(
                    "show ip route vrf VRF500 json", isjson=True)
            except Exception as exc:
                errors.append("leaf5 VRF: " + repr(exc))
            for leaf in ROBOT_LEAVES:
                try:
                    raw = self.tgen.net[leaf].cmd_raises(
                        "ip -j neigh show dev br1000")
                    neighbors[leaf] = json.loads(raw)
                except Exception as exc:
                    neighbors[leaf] = None
                    errors.append(leaf + " neighbors: " + repr(exc))
            zebra_arp = {}
            if self.capture_zebra_arp:
                for leaf in ROBOT_LEAVES:
                    try:
                        zebra_arp[leaf] = self.tgen.gears[leaf].vtysh_cmd(
                            "show evpn arp-cache vni 1000")
                    except Exception as exc:
                        errors.append(leaf + " zebra ARP cache: " + repr(exc))
            t1 = time.time()
            # Keep raw read-only evidence to diagnose kernel vs zebra vs BGP.
            try:
                (self.folder / "per_cycle_raw_cycle{}.json".format(cycle)).write_text(
                    json.dumps({"cycle": cycle, "started_epoch": t0,
                                "finished_epoch": t1, "leaf5_vrf_routes": routes,
                                "kernel_neighbors_by_leaf": neighbors,
                                "zebra_arp_cache_by_leaf": zebra_arp,
                                "errors": errors}, indent=2))
            except Exception as exc:
                errors.append("write raw snapshot: " + repr(exc))
            for slot, (cidr, mac) in sorted(assignment.items()):
                ip = cidr.split("/")[0]
                expected_leaf = "leaf" + slot[4]
                if routes is None:
                    route_status, present, hops, match = "unknown", "", "", ""
                else:
                    route_status, present, hops, match = check_route(
                        routes, ip + "/32", expected_leaf)
                neighbor_status, neighbor_mac, state = check_neighbor(
                    neighbors.get(expected_leaf), ip, mac)
                self.rows.append({
                    "cycle": cycle,
                    "movement_completed_epoch": "{:.6f}".format(movement_epoch),
                    "snapshot_started_epoch": "{:.6f}".format(t0),
                    "snapshot_finished_epoch": "{:.6f}".format(t1),
                    "crossed_next_cycle": "",  # annotated after all cycles finish
                    "robot_ip": ip, "robot_mac": mac, "expected_leaf": expected_leaf,
                    "expected_access_host": slot,
                    "local_neighbor_status": neighbor_status,
                    "local_neighbor_mac": neighbor_mac,
                    "local_neighbor_state": state,
                    "leaf5_route_status": route_status,
                    "leaf5_bgp_route_present": present,
                    "leaf5_observed_vteps": hops,
                    "leaf5_expected_vtep_match": match,
                    "snapshot_error": " | ".join(errors),
                })
            self.errors.extend(errors)
            _save_csv(self.folder / "per_cycle_route_checks.csv",
                      self.rows, CHECK_COLUMNS)
            self.queue.task_done()

    def __exit__(self, *_):
        self.queue.put(None)
        self.worker.join(timeout=30)
        if self.worker.is_alive():
            self.errors.append("Audit worker did not finish within 30s")
            return False
        # A snapshot overlapping the next move is not attributed to the
        # preceding cycle. Detect from real cycle start timestamps.
        events_path = self.folder / "cycle_events.csv"
        events = []
        if events_path.exists():
            with events_path.open(newline="") as f:
                events = list(csv.DictReader(f))
        starts = {int(e["cycle"]): float(e["start_epoch"])
                  for e in events if e.get("start_epoch")}
        summaries = []
        for row in self.rows:
            cycle = int(row["cycle"])
            next_start = starts.get(cycle + 1)
            crossed = bool(next_start is not None and
                           float(row["snapshot_finished_epoch"]) >= next_start)
            row["crossed_next_cycle"] = int(crossed)
        _save_csv(self.folder / "per_cycle_route_checks.csv", self.rows,
                  CHECK_COLUMNS)
        for cycle in sorted({int(r["cycle"]) for r in self.rows}):
            selected = [r for r in self.rows if int(r["cycle"]) == cycle]
            overlapped = bool(int(selected[0]["crossed_next_cycle"]))
            summary = {"cycle": cycle, "robots_checked": len(selected),
                       "snapshot_crossed_next_cycle": int(overlapped)}
            for field, label in (("leaf5_route_status", "route"),
                                 ("local_neighbor_status", "neighbor")):
                for status in ("matched", "missing", "wrong_vtep", "ambiguous",
                               "unknown", "wrong_mac", "incomplete"):
                    summary[label + "_" + status] = sum(
                        r[field] == status for r in selected)
            summaries.append(summary)
        if summaries:
            _save_csv(self.folder / "per_cycle_route_summary.csv", summaries,
                      list(summaries[0]))
        (self.folder / "per_cycle_audit_status.json").write_text(json.dumps({
            "read_only": True, "failed_the_pytest": False,
            "snapshot_errors": self.errors,
            "note": "Observations are taken after moves via a background thread. "
                    "A sample may be early, late or overlap another movement. "
                    "Unrecognized VTEP formats are unknown, not proven failures."
        }, indent=2))
        return False
