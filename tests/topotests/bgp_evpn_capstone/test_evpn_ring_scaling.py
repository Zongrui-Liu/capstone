"""Capture ten batches of simultaneous four-leaf robot mobility."""

import time
from pathlib import Path

import pytest

from bgp_evpn_capstone import evpn_capture as capture
from bgp_evpn_capstone import evpn_capture_mobility as mobility
from bgp_evpn_capstone import test_evpn_capstone as fabric


pytestmark = fabric.pytestmark
BATCH_INTERVAL_SECONDS = 40
ROBOTS_PER_LEAF = 10


def scaling_leaves():
    """Extend the robot host maps for this test while reusing the fabric links."""
    leaves = {}
    for leaf, spec in fabric.LEAVES.items():
        leaves[leaf] = spec.copy()
        if spec["l2vni"] == 1000:
            hosts = spec["hosts"].copy()
            first_address = min(int(name.removeprefix("host")) for name in hosts)
            for address in range(first_address + len(hosts), first_address + ROBOTS_PER_LEAF):
                hosts["host{}".format(address)] = (
                    "45.0.0.{}/24".format(address), "00:00:00:00:00:{:02d}".format(address)
                )
            leaves[leaf]["hosts"] = hosts
    return leaves


def setup_module(mod):
    """Start a fresh fabric with GARP acceptance enabled before robot discovery."""
    fabric.setup_fabric(mod, early_arp_accept=True, leaves=scaling_leaves())


def teardown_module(mod):
    """Stop the fabric and its route sampler as in the other capstone tests."""
    fabric.teardown_module(mod)


def select_batch(robot_leaves, states, hosts_per_leaf, last_move):
    """Select the least recently moved robot identities on each current leaf.

    robot_leaves lists the leaf names in ring order. states contains each
    slot's current host/leaf/IP/MAC record. hosts_per_leaf is the batch size
    on one leaf. last_move maps a robot MAC to its last batch number, with
    missing MACs treated as never moved. MAC order breaks ties. The returned
    states are grouped by leaf for rotate_live_ring.
    """
    selected = []
    for leaf in robot_leaves:
        candidates = []
        for state in states:
            if state["leaf"] == leaf:
                mac = state["mac"]
                candidates.append((last_move.get(mac, 0), mac, state))
        assert len(candidates) >= hosts_per_leaf, "Too few robots on " + leaf
        for _, _, state in sorted(candidates)[:hosts_per_leaf]:
            selected.append(state)
    return selected


def capture_batches(tgen, session, robot_leaves, states, batch_count):
    """Rotate growing batches in the active capture at fixed 40-second starts.

    tgen is the running Topogen fabric. session is from capture_start, with
    experiment.moves initially empty. states describes the current host slots.
    batch_count is the number of robots per leaf in the final batch. Each
    completed observation window runs to the next start or the final deadline.
    """
    slots = {state["host"]: state for state in states}
    last_move = {}
    moves = session["experiment"]["moves"]
    capture.capture_mark(session, "mobility_start")
    schedule_origin = time.monotonic()
    for size in range(1, batch_count + 1):
        selected = select_batch(robot_leaves, slots.values(), size, last_move)
        reused = 0
        for state in selected:
            if size > 1 and last_move.get(state["mac"]) == size - 1:
                reused += 1
        start_at = schedule_origin + (size - 1) * BATCH_INTERVAL_SECONDS
        time.sleep(max(0, start_at - time.monotonic()))
        fabric.logger.info("Ring batch %d/%d moves %d robots", size, batch_count, len(selected))
        start = capture.capture_mark(session, "ring_batch_{}_start".format(size))
        if moves:
            moves[-1]["end_epoch"] = start["timestamp_epoch"]
        move = {
            "hosts_per_leaf": size,
            "identity_moves": len(selected),
            "reused_from_previous": reused,
            "before_hosts": selected,
            "after_hosts": [],
            "start_epoch": start["timestamp_epoch"],
        }
        moves.append(move)

        # The IP and MAC stages run across the entire batch before checking slots.
        after = mobility.rotate_live_ring(tgen, session, selected, hosts_per_leaf=size)
        for state in after:
            observed = fabric._mobility_host_state(tgen, state["host"])
            assert observed == state, "Unexpected identity on " + state["host"]
            slots[state["host"]] = observed
            last_move[state["mac"]] = size
        move["after_hosts"] = after

    end_at = schedule_origin + batch_count * BATCH_INTERVAL_SECONDS
    time.sleep(max(0, end_at - time.monotonic()))
    end = capture.capture_mark(session, "mobility_end")
    moves[-1]["end_epoch"] = end["timestamp_epoch"]


def test_evpn_ring_mobility_scaling():
    """Measure four Type-2 series for batches of 4, 8, through 40 robots."""
    tgen = fabric.get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    leaves = tgen.capstone_leaves
    robot_leaves = [leaf for leaf, spec in leaves.items() if spec["l2vni"] == 1000]
    assert len(robot_leaves) == 4
    assert all(len(leaves[leaf]["hosts"]) == ROBOTS_PER_LEAF for leaf in robot_leaves)
    states = mobility.read_robot_host_states(tgen, fabric)
    fabric._mobility_wait(fabric._mobility_check_sessions, (tgen,), timeout=45)
    fabric._prime_host_adjacencies(tgen)
    arp_settings = mobility.enable_kernel_arp_settings(tgen, fabric, states)
    readiness = mobility.wait_for_stability(tgen, fabric, states, stable_seconds=2)

    # Keep one BGP capture spanning all ten batches, plus host-port ARP markers.
    session = capture.capture_start(
        tgen, spine_names=list(fabric.SPINES), leaf_names=list(leaves)
    )
    session["experiment"] = {
        "kind": "ring_scaling",
        "method": "Clockwise ring mobility with automatic GARP",
        "batch_interval_seconds": BATCH_INTERVAL_SECONDS,
        "moves": [],
        "vtep_leaves": {spec["lo"]: leaf for leaf, spec in leaves.items()},
    }
    directory = Path(session["directory"])
    try:
        capture._write_json(directory / "readiness.json", readiness)
        capture._write_json(directory / "kernel_arp_settings.json", arp_settings)
        mobility.add_access_captures(tgen, session, states)
        time.sleep(mobility.LIVE_RING_BASELINE_SECONDS)
        capture_batches(tgen, session, robot_leaves, states, batch_count=ROBOTS_PER_LEAF)
    finally:
        capture.capture_stop(session)
        moves = session["experiment"]["moves"]
        if moves and "end_epoch" not in moves[-1]:
            moves[-1]["end_epoch"] = session["stopped_epoch"]
            moves[-1]["incomplete"] = True
        mobility.decode_arp_arrivals(session)
        summary = capture.capture_analyze(session)
        fabric.logger.info("Offline Type-2 timeline %s", summary["timeline_html"])
        print("Ring scaling report", summary["timeline_html"])
