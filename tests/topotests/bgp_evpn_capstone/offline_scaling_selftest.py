"""Offline regression checks for the ORIGINAL ring workflow plus scaling.

Run: sudo -E python3 offline_scaling_selftest.py
No FRR, root privileges, or external packages are required.
"""
import unittest
from robot_population import robot_settings, make_leaves
from ring_mobility import active_rings, RingMover


class FakeHost:
    def __init__(self, ip, mac):
        self.ip, self.mac = ip, mac
        self.up = True

    def cmd_raises(self, command):
        if command == "ip link set dev eth0 down":
            self.up = False
        elif command == "ip link set dev eth0 up":
            self.up = True
        elif command == "ip -4 addr flush dev eth0":
            assert not self.up
            self.ip = ""
        elif command.startswith("ip link set dev eth0 address "):
            assert not self.up
            self.mac = command.split()[-1]
        elif command.startswith("ip address add "):
            assert not self.up
            self.ip = command.split()[3]
        elif command.startswith("ip route replace default via "):
            assert self.up
        elif command == "sysctl -w net.ipv4.conf.eth0.arp_notify=1":
            pass
        else:
            raise AssertionError(command)

    def cmd(self, command):
        return ""


class FakeTopology:
    def __init__(self, leaves):
        self.net = {
            name: FakeHost(ip, mac)
            for spec in leaves.values()
            for name, (ip, mac) in spec["hosts"].items()
        }


class ScalingTests(unittest.TestCase):
    def test_original_eight_host_layout(self):
        leaves = make_leaves(8)
        for number in range(1, 5):
            self.assertEqual(
                list(leaves["leaf{}".format(number)]["hosts"]),
                ["host{}1".format(number), "host{}2".format(number)],
            )
            for index in (1, 2):
                ip, mac = leaves["leaf{}".format(number)]["hosts"]["host{}{}".format(number,index)]
                self.assertEqual(ip, "45.0.0.{}{}".format(number, index) + "/24")
                self.assertEqual(mac, "00:00:00:00:00:{}{}".format(number, index))
        self.assertEqual(leaves["leaf5"]["hosts"], {
            "controller": ("20.0.0.51/24", "00:00:00:00:00:51")
        })

    def test_population_configuration(self):
        self.assertEqual(robot_settings({}), (8, 0, 8))
        self.assertEqual(robot_settings({"CAPSTONE_ROBOT_COUNT":"16", "CAPSTONE_EXTRA_PER_LEAF":"2"}), (16, 2, 24))
        self.assertEqual(robot_settings({"CAPSTONE_ROBOT_COUNT":"8", "CAPSTONE_RING_ROBOTS":"4"}), (8,0,8))
        for bad in (0, 2, 5, 201, 204):
            with self.assertRaises(ValueError):
                robot_settings({"CAPSTONE_ROBOT_COUNT": str(bad)})

    def test_original_rings_unmodified(self):
        self.assertEqual(active_rings(4), (("host11","host21","host31","host41"),))
        self.assertEqual(active_rings(8), (("host11","host21","host31","host41"), ("host12","host22","host32","host42")))
        self.assertEqual(active_rings(2), (("host11", "host21"),))

    def test_all_sizes_four_cycles(self):
        for count in (4,8,12,16,24,32,48,200):
            with self.subTest(count=count):
                leaves=make_leaves(count)
                all_identities = [value for leaf in ("leaf1","leaf2","leaf3","leaf4") for value in leaves[leaf]["hosts"].values()]
                self.assertEqual(len(set(all_identities)),count)
                self.assertEqual(len(set(v[0] for v in all_identities)),count)
                self.assertEqual(len(set(v[1] for v in all_identities)),count)
                self.assertTrue(all(len(leaves["leaf{}".format(l)]["hosts"]) == count//4 for l in range(1,5)))
                mover=RingMover(FakeTopology(leaves),leaves,count,trigger_gateway_ping=False)
                initial=dict(mover.assignment)
                self.assertEqual(len(initial),count)
                for _ in range(4):
                    mover.step()
                self.assertEqual(initial,mover.assignment)

    def test_stationary_hosts_unchanged(self):
        leaves=make_leaves(8)
        topo=FakeTopology(leaves)
        original=(topo.net['host12'].ip, topo.net['host12'].mac)
        mover=RingMover(topo,leaves,4,trigger_gateway_ping=False)
        mover.step()
        self.assertEqual((topo.net['host12'].ip, topo.net['host12'].mac),original)


if __name__ == '__main__':
    unittest.main(verbosity=2)
