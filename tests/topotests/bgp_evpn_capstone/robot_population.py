"""Configurable, equal robot population for the existing Capstone EVPN fabric.

Identity slots remain the Linux host namespaces (host11, host21, ...).
Mobility is emulated by rotating IP/MAC identities among slots; host links
stay connected to their original leaves. For stable comparisons, host11/12,
host21/22, host31/32 and host41/42 retain their original IP/MAC values.
"""
import os

ROBOT_LEAVES = ("leaf1", "leaf2", "leaf3", "leaf4")
DEFAULT_ROBOT_COUNT = 8  # Restore original eight-host topology when unset.
MAX_ROBOT_COUNT = 200  # 50/leaf; fits in the 45.0.0.0/24 pool below.


def _int_setting(name, value):
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("{} must be an integer, got {!r}".format(name, value)) from exc
    return parsed


def robot_settings(env=None):
    """Return (base_count, extra_per_leaf, total_count).

    CAPSTONE_ROBOT_COUNT controls configured hosts, independently of
    CAPSTONE_RING_ROBOTS (the number of identities rotating in the ring).
    """
    env = os.environ if env is None else env
    base = _int_setting(
        "CAPSTONE_ROBOT_COUNT", env.get("CAPSTONE_ROBOT_COUNT", DEFAULT_ROBOT_COUNT)
    )
    extra = _int_setting("CAPSTONE_EXTRA_PER_LEAF", env.get("CAPSTONE_EXTRA_PER_LEAF", "0"))
    total = base + 4 * extra
    if base < 4 or base % 4:
        raise ValueError("Base robot count must be a positive multiple of four (4, 8, 12, ...)")
    if extra < 0:
        raise ValueError("CAPSTONE_EXTRA_PER_LEAF cannot be negative")
    if total > MAX_ROBOT_COUNT:
        raise ValueError("At most {} robots are supported within this /24 test layout".format(MAX_ROBOT_COUNT))
    return base, extra, total


def make_leaves(total_robots):
    """Build the original five-leaf layout with exactly N robot namespaces.

    Extra hosts use unique IPs from .50 upward and locally administered MACs.
    Identity values are independent of the configured total, so increasing
    the test population doesn't renumber identities that already existed.
    """
    if not isinstance(total_robots, int) or total_robots < 4 or total_robots % 4:
        raise ValueError("Robot count must be a multiple of four >= 4")
    if total_robots > MAX_ROBOT_COUNT:
        raise ValueError("Maximum robot count is {}".format(MAX_ROBOT_COUNT))
    per_leaf = total_robots // 4
    leaves = {}
    for leaf_number in range(1, 5):
        hosts = {}
        for index in range(1, per_leaf + 1):
            host = "host{}{}".format(leaf_number, index)
            if index <= 2:
                octet = 10 * leaf_number + index
                mac = "00:00:00:00:00:{}{}".format(leaf_number, index)
            else:
                octet = 50 + (index - 3) * 4 + leaf_number - 1
                mac = "02:ca:00:{:02x}:00:{:02x}".format(leaf_number, index)
            if octet > 254:
                raise ValueError("No IPv4 addresses remaining in 45.0.0.0/24")
            hosts[host] = ("45.0.0.{}/24".format(octet), mac)
        leaves["leaf{}".format(leaf_number)] = {
            "lo": "10.0.0.{}".format(leaf_number),
            "l2vni": 1000, "l2br": "br1000", "svi": "45.0.0.1/24",
            "hosts": hosts, "gw": "45.0.0.1",
        }
    leaves["leaf5"] = {
        "lo": "10.0.0.5", "l2vni": 2000, "l2br": "br2000",
        "svi": "20.0.0.1/24",
        "hosts": {"controller": ("20.0.0.51/24", "00:00:00:00:00:51")},
        "gw": "20.0.0.1",
    }
    hosts = [identity for leaf in ROBOT_LEAVES for identity in leaves[leaf]["hosts"].values()]
    ips = [value[0] for value in hosts]
    macs = [value[1] for value in hosts]
    if len(set(ips)) != total_robots or len(set(macs)) != total_robots:
        raise AssertionError("Duplicate IP or MAC assigned to a robot")
    return leaves
