"""Fast offline checks; no FRR, Munet or topology required."""
import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time

from ring_cycle_audit import CycleRouteAudit, check_neighbor, check_route


def test_route_classifier():
    routes = {"45.0.0.11/32": [{"protocol": "bgp", "selected": True,
                                 "nexthops": [{"ip": "10.0.0.2"}]}],
              "20.0.0.0/24": [{"protocol": "connected"}]}
    assert check_route(routes, "45.0.0.11/32", "leaf2") == (
        "matched", 1, "10.0.0.2", 1)
    assert check_route(routes, "45.0.0.11/32", "leaf3") == (
        "wrong_vtep", 1, "10.0.0.2", 0)
    assert check_route(routes, "45.0.0.12/32", "leaf3")[0] == "missing"
    assert check_route({"vrf": {}}, "45.0.0.11/32", "leaf3")[0] == "unknown"
    assert check_route({"45.0.0.11/32": [{"protocol": "bgp", "nexthops": [
        {"ip": "fe80::a"}]}]}, "45.0.0.11/32", "leaf3")[0] == "unknown"
    assert check_route({"45.0.0.11/32": [{"protocol": "bgp", "nexthops": [
        {"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}]}]},
        "45.0.0.11/32", "leaf1")[0] == "ambiguous"


def test_neighbor_classifier():
    row = [{"dst": "45.0.0.11", "lladdr": "00:00:00:00:00:11", "state": ["REACHABLE"]}]
    assert check_neighbor(row, "45.0.0.11", "00:00:00:00:00:11")[0] == "matched"
    assert check_neighbor(row, "45.0.0.12", "00:00:00:00:00:12")[0] == "missing"
    assert check_neighbor(None, "45.0.0.12", "00:00:00:00:00:12")[0] == "unknown"


class FakeFRR:
    def vtysh_cmd(self, command, isjson):
        assert command == "show ip route vrf VRF500 json"
        return {"45.0.0.11/32": [{"protocol": "bgp", "nexthops": [
            {"ip": "10.0.0.1"}]}], "20.0.0.0/24": [{"protocol": "connected"}]}


class FakeNet:
    def __init__(self, name):
        self.name = name

    def cmd_raises(self, command):
        assert command == "ip -j neigh show dev br1000"
        if self.name == "leaf1":
            return json.dumps([{"dst": "45.0.0.11", "lladdr": "00:00:00:00:00:11"}])
        return "[]"


def test_background_audit_does_not_fail_or_send_traffic():
    tgen = SimpleNamespace(gears={"leaf5": FakeFRR()},
                           net={n: FakeNet(n) for n in ("leaf1", "leaf2", "leaf3", "leaf4")})
    with TemporaryDirectory() as folder:
        with CycleRouteAudit(tgen, folder) as audit:
            audit.enqueue(1, {"host11": ("45.0.0.11/24", "00:00:00:00:00:11")}, time.time())
        checks = list(csv.DictReader((Path(folder) / "per_cycle_route_checks.csv").open()))
        assert len(checks) == 1
        assert checks[0]["leaf5_route_status"] == "matched"
        assert checks[0]["local_neighbor_status"] == "matched"
        assert (Path(folder) / "per_cycle_route_summary.csv").exists()
