"""Configure the population and timers for the existing continuous ring test."""

import json
import math
import os
import time
from functools import partial

import pytest

from capstone_scaling_gateway_arp import move_and_probe
from capstone_scaling_gc600 import apply_neighbor_timer
from capstone_scaling_queues import measure_batches


DEFAULT_ROBOTS_PER_LEAF = 20
ORIGINAL_ROBOTS_PER_LEAF = 10
ROBOT_LEAF_COUNT = 4
FIRST_ADDITIONAL_ADDRESS = 61
LAST_USABLE_ADDRESS = 254
DEFAULT_GC_STALE_SECONDS = 1200


def read_integer_option(name, default):
    """Read a named environment option as an integer, using its default when absent."""
    raw = os.environ.get(name, str(default))
    try:
        return int(raw)
    except ValueError as error:
        raise ValueError("{} must be an integer".format(name)) from error


def configured_robot_count():
    """Read the number of robot hosts per leaf allowed by the /24 address plan."""
    available = LAST_USABLE_ADDRESS - FIRST_ADDITIONAL_ADDRESS + 1
    maximum = ORIGINAL_ROBOTS_PER_LEAF + available // ROBOT_LEAF_COUNT
    count = read_integer_option("CAPSTONE_ROBOTS_PER_LEAF", DEFAULT_ROBOTS_PER_LEAF)
    if not 1 <= count <= maximum:
        raise ValueError("CAPSTONE_ROBOTS_PER_LEAF must be between 1 and {}".format(maximum))
    return count


def configured_gc_stale_seconds():
    """Read the Linux IPv4 neighbor garbage-collection age in whole seconds."""
    seconds = read_integer_option("CAPSTONE_GC_STALE_SECONDS", DEFAULT_GC_STALE_SECONDS)
    if seconds < 0:
        raise ValueError("CAPSTONE_GC_STALE_SECONDS must be zero or a positive integer")
    return seconds


def configured_batch_interval(default):
    """Read the number of seconds between consecutive batch starts."""
    raw = os.environ.get("CAPSTONE_BATCH_INTERVAL_SECONDS", str(default))
    try:
        seconds = float(raw)
    except ValueError as error:
        raise ValueError("CAPSTONE_BATCH_INTERVAL_SECONDS must be a positive number") from error
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("CAPSTONE_BATCH_INTERVAL_SECONDS must be a positive, finite number")
    return seconds


def expand_existing_leaves(leaves, robots_per_leaf):
    """Select base slots and allocate disjoint extra IP/MAC pairs on each leaf."""
    names = [leaf for leaf, spec in leaves.items() if spec["l2vni"] == 1000]
    assert len(names) == ROBOT_LEAF_COUNT
    extra = max(0, robots_per_leaf - ORIGINAL_ROBOTS_PER_LEAF)
    for index, leaf in enumerate(names):
        existing = leaves[leaf]["hosts"]
        assert len(existing) == ORIGINAL_ROBOTS_PER_LEAF
        hosts = dict(list(existing.items())[:robots_per_leaf])
        first = FIRST_ADDITIONAL_ADDRESS + index * extra
        for address in range(first, first + extra):
            name = "host{}".format(address)
            assert name not in hosts
            hosts[name] = (
                "45.0.0.{}/24".format(address),
                "00:00:00:00:{:02d}:{:02d}".format(address // 100, address % 100),
            )
        assert len(hosts) == robots_per_leaf
        leaves[leaf]["hosts"] = hosts
    all_hosts = [name for spec in leaves.values() for name in spec["hosts"]]
    all_macs = [mac for spec in leaves.values() for _, mac in spec["hosts"].values()]
    all_ips = [ip for spec in leaves.values() for ip, _ in spec["hosts"].values()]
    assert len(all_hosts) == len(set(all_hosts)) == len(set(all_macs)) == len(set(all_ips)) == ROBOT_LEAF_COUNT * robots_per_leaf + 1
    return leaves


def read_duplicate_tables(tgen):
    """Read current EVPN MAC duplicate flags on the four robot leaves."""
    tables = {}
    for leaf, spec in tgen.capstone_leaves.items():
        if spec["l2vni"] == 1000:
            command = "show evpn mac vni 1000 duplicate json"
            tables[leaf] = json.loads(tgen.gears[leaf].vtysh_cmd(command, raises=True))
    return tables


def record_duplicates(rotate, capture, tgen, session, before, hosts_per_leaf=1):
    """Check duplicate flags after the original GARP and gateway ARP stages."""
    after = rotate(tgen, session, before, hosts_per_leaf=hosts_per_leaf)
    time.sleep(0.5)
    session["experiment"]["expanded_ring"]["duplicate_checks"].append({
        "robots_moved": len(after), "epoch": time.time(), "tables": read_duplicate_tables(tgen),
    })
    checked = capture.capture_mark(session, "ring_batch_{}_duplicate_check".format(hosts_per_leaf))
    experiment = session["experiment"]
    elapsed = checked["timestamp_epoch"] - experiment["moves"][-1]["start_epoch"]
    if elapsed >= experiment["batch_interval_seconds"]:
        raise RuntimeError(
            "The move, ARP and duplicate check took {:.2f} s. Increase "
            "CAPSTONE_BATCH_INTERVAL_SECONDS above {} s.".format(elapsed, experiment["batch_interval_seconds"])
        )
    return after


def run_expanded_batches(run, gc_stale_seconds, tgen, session, robot_leaves, states, batch_count):
    """Save the expanded scope and observe duplicate flags at both run boundaries."""
    assert len(states) == ROBOT_LEAF_COUNT * batch_count
    session["experiment"]["expanded_ring"] = {
        "robots_per_leaf": batch_count,
        "gc_stale_seconds": gc_stale_seconds,
        "duplicate_start": read_duplicate_tables(tgen),
        "duplicate_checks": [],
    }
    try:
        return run(tgen, session, robot_leaves, states, batch_count)
    finally:
        session["experiment"]["expanded_ring"]["duplicate_end"] = read_duplicate_tables(tgen)


def pytest_collection_modifyitems(config, items):
    """Extend the existing scaling test while keeping its selection and schedule."""
    for item in items:
        if item.name == "test_evpn_ring_mobility_scaling":
            scaling = item.module
            robots_per_leaf = configured_robot_count()
            gc_stale_seconds = configured_gc_stale_seconds()
            batch_interval_seconds = configured_batch_interval(scaling.BATCH_INTERVAL_SECONDS)
            existing = scaling.scaling_leaves()
            apply_neighbor_timer(config, scaling, seconds=gc_stale_seconds)
            patch = pytest.MonkeyPatch()
            config.add_cleanup(patch.undo)
            patch.setattr(scaling, "ROBOTS_PER_LEAF", robots_per_leaf)
            patch.setattr(scaling, "BATCH_INTERVAL_SECONDS", batch_interval_seconds)
            patch.setattr(scaling, "scaling_leaves", partial(expand_existing_leaves, existing, robots_per_leaf))
            runner = partial(run_expanded_batches, scaling.capture_batches, gc_stale_seconds)
            patch.setattr(scaling, "capture_batches", partial(measure_batches, runner))
            probe = partial(move_and_probe, scaling.mobility.rotate_live_ring, scaling.capture)
            patch.setattr(scaling.mobility, "rotate_live_ring", partial(record_duplicates, probe, scaling.capture))
            return
