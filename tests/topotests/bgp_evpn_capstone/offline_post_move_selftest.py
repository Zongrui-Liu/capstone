"""Offline tests for optional stress-only post-movement ARP interventions."""
import csv
import tempfile
import unittest
from pathlib import Path

from ring_mobility import RingMover, run_ring_experiment
from robot_population import make_leaves


class Host:
    def __init__(self, ip, mac):
        self.ip, self.mac, self.up = ip, mac, True
        self.commands = []
        self.probe_return_code = 0

    def cmd_raises(self, cmd):
        self.commands.append(cmd)
        if cmd == "command -v arping":
            return "/usr/bin/arping\n"
        if cmd.startswith("sysctl -w net.ipv4.conf.eth0.arp_notify=1"):
            return ""
        if cmd == "ip link set dev eth0 down":
            self.up = False
        elif cmd == "ip -4 addr flush dev eth0":
            self.ip = ""
        elif cmd.startswith("ip link set dev eth0 address "):
            self.mac = cmd.split()[-1]
        elif cmd.startswith("ip address add "):
            self.ip = cmd.split()[3]
        elif cmd == "ip link set dev eth0 up":
            self.up = True
        elif cmd.startswith("ip route replace default via "):
            assert self.up
        else:
            raise AssertionError(cmd)
        return ""

    def cmd(self, cmd):
        self.commands.append(cmd)
        if "__CAPSTONE_ACTION_RC__=" in cmd:
            return "sample output\n__CAPSTONE_ACTION_RC__={}\n".format(self.probe_return_code)
        return ""


class Topology:
    def __init__(self, leaves):
        self.net = {name: Host(ip, mac)
                    for spec in leaves.values() for name, (ip, mac) in spec["hosts"].items()}


class PostMoveTests(unittest.TestCase):
    def test_all_modes(self):
        for mode, expected in (("none", None),
                               ("garp", "arping -U -I eth0 -c 1"),
                               ("gateway_arp", "arping -I eth0 -c 1"),
                               ("gateway_ping", "ping -n -c 1")):
            with self.subTest(mode=mode):
                leaves = make_leaves(8)
                topo = Topology(leaves)
                mover = RingMover(topo, leaves, 4, kernel_arp_notify=True,
                                  trigger_gateway_ping=False,
                                  post_move_action=mode)
                original = dict(mover.assignment)
                with tempfile.TemporaryDirectory() as tmp:
                    run_ring_experiment(mover, 4, 0.001, tmp,
                                        baseline_seconds=0, recovery_seconds=0)
                    with open(Path(tmp) / "cycle_events.csv", newline="") as f:
                        cycles = list(csv.DictReader(f))
                    with open(Path(tmp) / "post_move_actions.csv", newline="") as f:
                        actions = list(csv.DictReader(f))
                    self.assertEqual(len(cycles), 4)
                    self.assertEqual([r["post_move_action"] for r in cycles], [mode]*4)
                    self.assertEqual(len(actions), 0 if mode=="none" else 16)
                    self.assertEqual(original, mover.assignment)
                    for h in mover.slots:
                        commands = topo.net[h].commands
                        if mode == "none":
                            self.assertFalse(any("arping " in c or "ping -n" in c for c in commands))
                        else:
                            self.assertEqual(sum(expected in c for c in commands),4)
                            self.assertEqual((topo.net[h].ip, topo.net[h].mac),original[h])

    def test_nonzero_ping_is_recorded_without_aborting_stress(self):
        leaves = make_leaves(4)
        topo = Topology(leaves)
        for h in topo.net.values():
            h.probe_return_code = 1
        mover = RingMover(topo, leaves, 4,
                          trigger_gateway_ping=False,
                          post_move_action="gateway_ping")
        with tempfile.TemporaryDirectory() as tmp:
            run_ring_experiment(mover, 2, .001, tmp,
                                baseline_seconds=0, recovery_seconds=0)
            with open(Path(tmp) / "cycle_events.csv", newline="") as f:
                cycles = list(csv.DictReader(f))
            self.assertEqual([int(c["post_move_rc_nonzero"]) for c in cycles], [4,4])
            self.assertEqual([int(c["success"]) for c in cycles], [1,1])

    def test_invalid_mode_fails(self):
        with self.assertRaises(ValueError):
            RingMover(Topology(make_leaves(4)), make_leaves(4), 4,
                      post_move_action="arp_magic")


if __name__ == "__main__":
    unittest.main(verbosity=2)
