"""Offline checks for scaled robot layout and ring identity rotation.

Run from test directory: python3 -m unittest -v test_robot_population_offline
"""
import unittest

from robot_population import make_leaves, robot_settings
from ring_mobility import RingMover, active_rings


class FakeHost:
    def __init__(self, ip, mac):
        self.ip = ip
        self.mac = mac
        self.up = True

    def cmd_raises(self, command):
        if command == "ip link set dev eth0 down":
            self.up = False
        elif command == "ip link set dev eth0 up":
            self.up = True
        elif command == "ip -4 addr flush dev eth0":
            self.ip = ""
        elif command.startswith("ip link set dev eth0 address "):
            self.mac = command.split()[-1]
        elif command.startswith("ip address add "):
            self.ip = command.split()[3]
        elif command.startswith("ip route replace default via "):
            pass
        else:
            raise AssertionError("Unexpected command: " + command)
        return ""

    def cmd(self, command):
        return ""


class FakeTopology:
    def __init__(self, leaves):
        self.net = {host: FakeHost(ip, mac)
                    for leaf in leaves.values()
                    for host, (ip, mac) in leaf["hosts"].items()}


class PopulationTests(unittest.TestCase):
    def test_scale_identity_uniqueness(self):
        for count in (4, 8, 12, 16, 24, 32, 48, 200):
            leaves = make_leaves(count)
            hosts = [item for i in range(1, 5)
                     for item in leaves["leaf{}".format(i)]["hosts"].items()]
            self.assertEqual(len(hosts), count)
            self.assertEqual(len({v[0] for _, v in hosts}), count)
            self.assertEqual(len({v[1] for _, v in hosts}), count)
            self.assertEqual({h for h, _ in hosts}, {h for ring in active_rings(count) for h in ring})
            self.assertEqual([len(leaves[f"leaf{i}"]["hosts"]) for i in range(1, 5)], [count // 4] * 4)

    def test_legacy_identity_retained(self):
        original = make_leaves(8)
        scaled = make_leaves(32)
        for i in range(1, 5):
            for idx in (1, 2):
                host = f"host{i}{idx}"
                self.assertEqual(original[f"leaf{i}"]["hosts"][host],
                                 scaled[f"leaf{i}"]["hosts"][host])

    def test_env_parsing_and_rejection(self):
        self.assertEqual(robot_settings({}), (32, 0, 32))
        self.assertEqual(robot_settings({"CAPSTONE_ROBOT_COUNT": "16",
                                         "CAPSTONE_EXTRA_PER_LEAF": "2"}), (16, 2, 24))
        self.assertEqual(robot_settings({"CAPSTONE_RING_ROBOTS": "12"}), (12, 0, 12))
        for bad in ({"CAPSTONE_ROBOT_COUNT": "10"},
                    {"CAPSTONE_ROBOT_COUNT": "8", "CAPSTONE_RING_ROBOTS": "12"},
                    {"CAPSTONE_EXTRA_PER_LEAF": "-1"},
                    {"CAPSTONE_ROBOT_COUNT": "204"}):
            with self.assertRaises(ValueError):
                robot_settings(bad)

    def test_four_cycles_restore_original_identity_32_robots(self):
        leaves = make_leaves(32)
        topo = FakeTopology(leaves)
        mover = RingMover(topo, leaves, 32, trigger_gateway_ping=False)
        original = dict(mover.assignment)
        for _ in range(4):
            mover.step()
        self.assertEqual(mover.assignment, original)
        for host in mover.slots:
            self.assertEqual(topo.net[host].ip, original[host][0])
            self.assertEqual(topo.net[host].mac, original[host][1])


if __name__ == "__main__":
    unittest.main()
