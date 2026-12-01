"""Add one normal gateway ARP per moved robot to the continuous ring run."""

import re
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial

import pytest

from capstone_scaling_gc600 import apply_neighbor_timer
from capstone_scaling_queues import measure_batches


GATEWAY_ARP_DELAY_SECONDS = 0.5


def pytest_collection_modifyitems(config, items):
    """Keep the continuous test, timer and queue sampler; extend its move stage."""
    for item in items:
        if item.name == "test_evpn_ring_mobility_scaling":
            scaling = item.module
            apply_neighbor_timer(config, scaling)
            patch = pytest.MonkeyPatch()
            config.add_cleanup(patch.undo)
            patch.setattr(scaling, "capture_batches", partial(measure_batches, scaling.capture_batches))
            patch.setattr(scaling.mobility, "rotate_live_ring",
                          partial(move_and_probe, scaling.mobility.rotate_live_ring, scaling.capture))
            return


def probe_gateway(host, state):
    """Send exactly one broadcast gateway ARP and record the observed response count."""
    command = "LC_ALL=C arping -I eth0 -b -c 1 {}".format(state["gateway"])
    start = time.time()
    status, stdout, stderr = host.cmd_status(command)
    end = time.time()
    sent = re.search(r"Sent (\d+) probes?", stdout)
    replies = re.search(r"Received (\d+) responses?", stdout)
    return {
        **state, "start_epoch": start, "end_epoch": end, "exit_status": status,
        "sent_requests": int(sent.group(1)) if sent else None,
        "received_replies": int(replies.group(1)) if replies else None,
        "stdout": stdout.strip(), "stderr": stderr.strip(),
    }


def move_and_probe(rotate, capture, tgen, session, before, hosts_per_leaf=1):
    """Finish the original IP/MAC rotation, then probe from the new host slots."""
    after = rotate(tgen, session, before, hosts_per_leaf=hosts_per_leaf)
    experiment = session["experiment"]
    if "gateway_arp" not in experiment:
        experiment["method"] += " · One normal gateway ARP after each move"
        experiment["gateway_arp"] = {"delay_seconds": GATEWAY_ARP_DELAY_SECONDS, "batches": []}
    time.sleep(GATEWAY_ARP_DELAY_SECONDS)
    label = "ring_batch_{}_gateway_arp".format(hosts_per_leaf)
    mark = capture.capture_mark(session, label + "_start")
    with ThreadPoolExecutor(max_workers=len(after)) as pool:
        pending = []
        for state in after:
            pending.append(pool.submit(probe_gateway, tgen.net[state["host"]], state))
        probes = [future.result() for future in pending]
    experiment["gateway_arp"]["batches"].append({
        "robots": len(after), "start_epoch": mark["timestamp_epoch"], "probes": probes,
    })
    capture.capture_mark(session, label + "_finish")
    received = sum(bool(probe["received_replies"]) for probe in probes)
    print("Gateway ARP: {}/{} robots received a reply".format(received, len(probes)), flush=True)
    return after
