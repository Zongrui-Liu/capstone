"""Apply a 600-second neighbor timer for a single scaling comparison run."""

from functools import wraps

import pytest


def pytest_collection_modifyitems(config, items):
    """Install the timer override before pytest starts the scaling topology."""
    for item in items:
        if item.name == "test_evpn_ring_mobility_scaling":
            apply_neighbor_timer(config, item.module)
            return


def apply_neighbor_timer(config, scaling, seconds=600):
    """Set the timer on each robot SVI and save the verified values in the capture."""
    settings = {}
    setup_leaf_dataplane = scaling.fabric._setup_leaf_dataplane
    capture_batches = scaling.capture_batches

    @wraps(setup_leaf_dataplane)
    def configure_leaf(tgen, leaf, spec):
        setup_leaf_dataplane(tgen, leaf, spec)
        if spec["l2vni"] != 1000:
            return

        router = tgen.net[leaf]
        sysctl_prefix = "net.ipv4.neigh.{}".format(spec["l2br"])
        timer_key = sysctl_prefix + ".gc_stale_time"
        previous = int(router.cmd_raises("sysctl -n " + timer_key))
        router.cmd_raises("sysctl -w {}={}".format(timer_key, seconds))
        applied = int(router.cmd_raises("sysctl -n " + timer_key))
        assert applied == seconds, "Unexpected gc_stale_time on " + leaf
        settings[leaf] = {
            "interface": spec["l2br"],
            "previous_gc_stale_time_seconds": previous,
            "gc_stale_time_seconds": applied,
            "base_reachable_time_ms": int(
                router.cmd_raises("sysctl -n " + sysctl_prefix + ".base_reachable_time_ms")
            ),
        }
        print("{} {}: gc_stale_time {} -> {} s".format(leaf, spec["l2br"], previous, applied), flush=True)

    @wraps(capture_batches)
    def record_timer_settings(tgen, session, robot_leaves, states, batch_count):
        assert set(settings) == set(robot_leaves)
        session["experiment"]["neighbor_timer_override"] = settings
        session["experiment"]["method"] += " (gc_stale_time = {} s)".format(seconds)
        return capture_batches(tgen, session, robot_leaves, states, batch_count)

    patch = pytest.MonkeyPatch()
    config.add_cleanup(patch.undo)
    patch.setattr(scaling.fabric, "_setup_leaf_dataplane", configure_leaf)
    patch.setattr(scaling, "capture_batches", record_timer_settings)
