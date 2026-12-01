"""Collect per-peer BGP queue depths during one unchanged scaling experiment."""

import csv
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path

import pytest

from capstone_scaling_gc600 import apply_neighbor_timer


INTERVAL_SECONDS = 0.15
FIELDS = (
    "round", "round_epoch", "leaf", "sample_start_epoch", "sample_end_epoch",
    "peer", "inq", "outq", "msg_rcvd", "msg_sent", "state", "error",
)


def pytest_collection_modifyitems(config, items):
    """Keep the 600-second setup and instrument only the scaling test."""
    for item in items:
        if item.name == "test_evpn_ring_mobility_scaling":
            scaling = item.module
            apply_neighbor_timer(config, scaling)
            patch = pytest.MonkeyPatch()
            config.add_cleanup(patch.undo)
            patch.setattr(scaling, "capture_batches", partial(measure_batches, scaling.capture_batches))
            return


def read_leaf(leaf, router, expected_peers):
    """Read one timestamped queue snapshot for each expected spine session."""
    started = time.time_ns() / 1e9
    try:
        text = router.cmd_raises("timeout 2s vtysh -d bgpd -c 'show bgp l2vpn evpn summary json'")
        ended = time.time_ns() / 1e9
        peers = json.loads(text)["peers"]
        records = []
        for peer in expected_peers:
            info = peers[peer]
            records.append({
                "peer": peer,
                "inq": int(info["inq"]), "outq": int(info["outq"]),
                "msg_rcvd": int(info["msgRcvd"]), "msg_sent": int(info["msgSent"]),
                "state": info["state"],
            })
    except Exception as error:
        ended = time.time_ns() / 1e9
        records = [{"error": str(error)[:600]}]

    for row in records:
        row.update(leaf=leaf, sample_start_epoch=started, sample_end_epoch=ended)
    return records


def sample_queues(tgen, leaves, expected_peers, output, stop, ready, errors):
    """Sample all leaf namespaces concurrently once per scheduled interval."""
    try:
        with output.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            deadline = time.monotonic()
            round_number = 0
            with ThreadPoolExecutor(max_workers=len(leaves)) as pool:
                while not stop.is_set():
                    round_epoch = time.time_ns() / 1e9
                    futures = []
                    for leaf in leaves:
                        futures.append(pool.submit(read_leaf, leaf, tgen.gears[leaf], expected_peers))
                    for future in futures:
                        for row in future.result():
                            writer.writerow(dict(row, round=round_number, round_epoch=round_epoch))
                    # Flush each round so progress and error rows can be checked while the test runs.
                    stream.flush()
                    ready.set()
                    round_number += 1
                    deadline += INTERVAL_SECONDS
                    now = time.monotonic()
                    if deadline < now:
                        # Skip missed deadlines rather than doing a burst of catch-up queries.
                        missed = int((now - deadline) / INTERVAL_SECONDS) + 1
                        deadline += missed * INTERVAL_SECONDS
                    stop.wait(max(0, deadline - now))
    except Exception as error:
        errors.append(error)
    finally:
        ready.set()


def measure_batches(capture_batches, tgen, session, robot_leaves, states, batch_count):
    """Bracket all batch windows with the read-only queue sampler."""
    leaves = list(tgen.capstone_leaves)
    expected_peers = ("eth-spine1", "eth-spine2")
    output = Path(session["directory"]) / "bgp_queue_samples.csv"
    session["experiment"]["bgp_queue_sampling"] = {
        "interval_seconds": INTERVAL_SECONDS, "leaves": leaves,
        "peer_interfaces": list(expected_peers), "file": output.name,
    }
    stop = threading.Event()
    ready = threading.Event()
    errors = []
    monitor = threading.Thread(
        target=sample_queues,
        args=(tgen, leaves, expected_peers, output, stop, ready, errors),
        daemon=True,
        name="leaf-bgp-queues",
    )
    monitor.start()
    try:
        if not ready.wait(timeout=5) or errors:
            raise RuntimeError("Could not start the BGP queue sampler", errors)
        # Record a few idle samples before the first move.
        time.sleep(3 * INTERVAL_SECONDS)
        return capture_batches(tgen, session, robot_leaves, states, batch_count)
    finally:
        stop.set()
        monitor.join(timeout=5)
        if monitor.is_alive() or errors:
            raise RuntimeError("BGP queue sampler did not finish cleanly", errors)
