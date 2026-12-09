"""Coordinated 2/4/8-robot clockwise IP/MAC identity rotation in FRR Topogen.

A 'cycle' is ONE one-leaf clockwise hop for all active identities. Four
cycles complete one revolution. Host namespaces/physical links do not move;
identity assignments to the pre-wired access ports rotate.
"""
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import shlex
from pathlib import Path
import time

RINGS = (
    ("host11", "host21", "host31", "host41"),
    ("host12", "host22", "host32", "host42"),
)


def active_rings(robot_count):
    if robot_count == 2:
        # Preserve the original two-host diagnostic mode.
        return (("host11", "host21"),)
    if robot_count < 4 or robot_count % 4:
        raise ValueError("robot_count must be 2 or a multiple of four")
    if robot_count in (4, 8):
        # The original legacy ring tuple and order are unchanged.
        return RINGS[:robot_count // 4]
    return tuple(
        tuple("host{}{}".format(leaf, index) for leaf in range(1, 5))
        for index in range(1, robot_count // 4 + 1)
    )


def _write_csv(path, rows, columns):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        w.writerows(rows)


class RingMover:
    """Assign one unique IP/MAC pair to each access slot after every rotation.

    Default down_up mode:
      take interfaces down, change identities, bring interfaces up.
    Alternative live mode (comparative diagnostic):
      keep interfaces UP, flush ALL old IPv4 addresses, add ALL new
      IPv4 addresses, then change MACs LAST to trigger arp_notify.
      Optional mac_first order: flush IPv4, change MACs, add IPv4.
      Optional ip_first_combined: flush globally, then IP/MAC/route per host
      in one ordered ip batch (not atomic).

    Operations on separate host namespaces are submitted to a thread pool, but
    Linux does NOT guarantee exact hardware-synchronous execution. Actual
    launch skew and batch duration are recorded.
    """

    def __init__(self, tgen, leaves, robot_count,
                 trigger_gateway_ping=True, kernel_arp_notify=False,
                 verify_local_state=False, movement_mode="down_up",
                 post_move_action=None, execution_backend=None):
        self.tgen = tgen
        self.rings = active_rings(robot_count)
        self.slots = tuple(name for ring in self.rings for name in ring)
        self.gateways = {}
        identities = {}
        for leaf, spec in leaves.items():
            for host, (ip, mac) in spec["hosts"].items():
                if host in self.slots:
                    identities[host] = (ip, mac.lower())
                    self.gateways[host] = spec["gw"]
        if set(identities) != set(self.slots):
            raise ValueError("The ring hosts must be defined in LEAVES")
        self.assignment = identities
        self.robot_count = robot_count
        self.trigger_gateway_ping = trigger_gateway_ping
        # None keeps the legacy RingMover behavior for OTHER tests.  The
        # scalable ring passes an explicit action, defaulting to "none".
        allowed = ("none", "garp", "gateway_arp", "gateway_ping")
        if post_move_action is not None and post_move_action not in allowed:
            raise ValueError("post_move_action must be one of: " + ", ".join(allowed))
        self.post_move_action = post_move_action
        self.post_move_latest = []
        if post_move_action in ("garp", "gateway_arp"):
            # Fail before captures start rather than silently running a no-op.
            # All hosts share the same container filesystem.
            try:
                self.tgen.net[self.slots[0]].cmd_raises("command -v arping")
            except Exception as exc:
                raise RuntimeError(
                    "The selected post-move mode requires iputils-arping "
                    "inside the FRR container (apt-get install iputils-arping)"
                ) from exc
        self.kernel_arp_notify = kernel_arp_notify
        self.verify_local_state = verify_local_state
        if movement_mode not in ("down_up", "live"):
            raise ValueError("movement_mode must be down_up or live")
        self.movement_mode = movement_mode
        self.live_order = os.environ.get("CAPSTONE_RING_LIVE_ORDER", "ip_first").strip().lower()
        if self.live_order not in ("ip_first", "mac_first", "ip_first_combined"):
            raise ValueError("CAPSTONE_RING_LIVE_ORDER must be ip_first, mac_first or ip_first_combined")
        # Opt-in execution backend; legacy behavior remains the default.
        self.execution_backend = execution_backend or os.environ.get("CAPSTONE_RING_EXEC_BACKEND", "legacy")
        if self.execution_backend not in ("legacy", "batch"):
            raise ValueError("CAPSTONE_RING_EXEC_BACKEND must be legacy or batch")
        if self.movement_mode == "live" and self.live_order == "ip_first_combined" and self.execution_backend != "batch":
            raise ValueError("ip_first_combined requires CAPSTONE_RING_EXEC_BACKEND=batch")
        verify_mode = os.environ.get("CAPSTONE_RING_COMBINE_VERIFY", "0").strip()
        if verify_mode not in ("0", "1"):
            raise ValueError("CAPSTONE_RING_COMBINE_VERIFY must be 0 or 1")
        self.combine_verify = verify_mode == "1"
        if self.combine_verify and not (self.movement_mode == "live" and
                self.live_order == "ip_first_combined" and self.execution_backend == "batch"
                and self.verify_local_state):
            raise ValueError("Combined verification requires live ip_first_combined, batch, and verify_local_state=True")
        workers = int(os.environ.get("CAPSTONE_RING_WORKERS", "32"))
        if workers < 1:
            raise ValueError("CAPSTONE_RING_WORKERS must be positive")
        self.workers = min(workers, len(self.slots))
        if self.kernel_arp_notify:
            # This runs inside each robot host network namespace.
            # Linux then sends GARP on eth0 UP/MAC changes.
            for host in self.slots:
                self.tgen.net[host].cmd_raises(
                    "sysctl -w net.ipv4.conf.eth0.arp_notify=1")

    def rotated(self):
        next_assignment = {}
        for ring in self.rings:
            for i, source in enumerate(ring):
                destination = ring[(i + 1) % len(ring)]
                next_assignment[destination] = self.assignment[source]
        return next_assignment

    def _parallel(self, fn):
        results = {}
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = {pool.submit(fn, host): host for host in self.slots}
            for future in as_completed(futures):
                results[futures[future]] = future.result()
        return results

    @staticmethod
    def _ip_batch(node, *commands, json_output=False):
        # One ip process in this host namespace. No -force: fail fast.
        # A batch is ordered, not transactional; errors abort the cycle.
        payload = " ".join(shlex.quote(command) for command in commands)
        return node.cmd_raises("printf '%s\\n' " + payload + (" | ip -j -batch -" if json_output else " | ip -4 -batch -"))

    def step(self):
        """Run one 4/8-way rotation, returning batch timing information.

        Raises on any failed command; no subsequent cycle should be attempted
        following a partial failed batch.
        """
        new_assignment = self.rotated()
        start = time.time()
        self.host_timing_latest = []
        live_flush_seconds = live_ip_route_seconds = live_mac_verify_seconds = live_mac_launch_skew = ""
        live_combined_seconds = live_combined_launch_skew = live_combined_verify_seconds = ""
        live_combined_program_verify_seconds = live_combined_completion_skew = ""

        def verify_identity(name, output=None):
            if not self.verify_local_state:
                return
            node = self.tgen.net[name]
            data = json.loads(node.cmd_raises("ip -j address show dev eth0") if output is None else output)
            if len(data) != 1:
                raise AssertionError("{}: eth0 not found".format(name))
            link = data[0]
            got_mac = (link.get("address") or "").lower()
            got_ips = {a.get("local") for a in link.get("addr_info", [])
                       if a.get("family") == "inet"}
            want_ip, want_mac = new_assignment[name]
            want_ip = want_ip.split("/")[0]
            if (got_mac != want_mac or got_ips != {want_ip}
                    or "UP" not in link.get("flags", [])):
                raise AssertionError(
                    "{} identity mismatch: wanted {}/{}, UP; got {}/{}, flags={}".format(
                        name, want_ip, want_mac, sorted(got_ips), got_mac,
                        link.get("flags")))

        if self.movement_mode == "down_up":
            def disconnect(name):
                began = time.time()
                node = self.tgen.net[name]
                if self.execution_backend == "batch":
                    self._ip_batch(node, "link set dev eth0 down", "address flush dev eth0")
                else:
                    node.cmd_raises("ip link set dev eth0 down")
                    node.cmd_raises("ip -4 addr flush dev eth0")
                return began

            phase_start = time.monotonic()
            down_started = self._parallel(disconnect)
            down_seconds = time.monotonic() - phase_start

            def program(name):
                ip, mac = new_assignment[name]
                node = self.tgen.net[name]
                if self.execution_backend == "batch":
                    self._ip_batch(node, "link set dev eth0 address {}".format(mac),
                                   "address add {} dev eth0".format(ip))
                else:
                    node.cmd_raises("ip link set dev eth0 address {}".format(mac))
                    node.cmd_raises("ip address add {} dev eth0".format(ip))

            phase_start = time.monotonic()
            self._parallel(program)
            program_seconds = time.monotonic() - phase_start

            def reconnect(name):
                node = self.tgen.net[name]
                began = time.time()
                node.cmd_raises("ip link set dev eth0 up")
                link_up = time.time()
                route_cmd = "ip route replace default via {} dev eth0".format(self.gateways[name])
                if self.execution_backend == "batch" and self.verify_local_state:
                    # Keep the separate link-up ACK timestamp used by audit_stress.
                    output = node.cmd_raises(route_cmd + " && ip -j address show dev eth0")
                    verify_identity(name, output)
                else:
                    node.cmd_raises(route_cmd)
                    verify_identity(name)
                return began, link_up, time.time()

            phase_start = time.monotonic()
            up_times = self._parallel(reconnect)
            up_seconds = time.monotonic() - phase_start
            up_started = {name: v[0] for name, v in up_times.items()}
            self.host_timing_latest = [dict(access_host=name, identity_ip=new_assignment[name][0].split("/")[0],
                identity_mac=new_assignment[name][1], leaf="leaf" + name[4],
                disconnect_start_epoch=down_started[name], link_up_command_start_epoch=v[0],
                link_up_command_end_epoch=v[1], local_ready_epoch=v[2]) for name,v in up_times.items()]
            down_skew = round(max(down_started.values()) - min(down_started.values()), 6)
            up_skew = round(max(up_started.values()) - min(up_started.values()), 6)
        else:
            # LIVE mode keeps eth0 UP. The ordering matters:
            # 1) remove all old IPs, preventing duplicate IPv4 identities;
            # ip_first (legacy): add IPs, then change MACs to trigger arp_notify.
            # mac_first: change MACs with all IPv4 addresses absent, then add IPs.
            # Phase barriers do not make MAC reassignment atomic.
            def remove_old_ip(name):
                began = time.time()
                self.tgen.net[name].cmd_raises("ip -4 addr flush dev eth0")
                return began

            phase_start = time.monotonic()
            flush_started = self._parallel(remove_old_ip)
            live_flush_seconds = time.monotonic() - phase_start

            def configure_new_ip(name):
                ip, _ = new_assignment[name]
                node = self.tgen.net[name]
                began = time.time()
                addr = "address add {} dev eth0".format(ip)
                route = "route replace default via {} dev eth0".format(self.gateways[name])
                if self.execution_backend == "batch":
                    self._ip_batch(node, addr, route)
                else:
                    node.cmd_raises("ip " + addr)
                    node.cmd_raises("ip " + route)
                return began, time.time()

            def configure_new_mac(name):
                _, mac = new_assignment[name]
                began = time.time()
                self.tgen.net[name].cmd_raises(
                    "ip link set dev eth0 address {}".format(mac))
                return began, time.time()

            def timed_phase(fn):
                phase_start = time.monotonic()
                results = self._parallel(fn)
                return results, time.monotonic() - phase_start

            if self.live_order == "ip_first_combined":
                def configure_combined(name):
                    ip, mac = new_assignment[name]
                    node = self.tgen.net[name]
                    began = time.time()
                    # Keep the IP before the MAC to preserve arp_notify.
                    # Route last minimizes the new-IP/old-MAC interval.
                    commands = ("address add {} dev eth0".format(ip),
                                "link set dev eth0 address {}".format(mac),
                                "route replace default via {} dev eth0".format(self.gateways[name]))
                    if self.combine_verify:
                        output = self._ip_batch(node, *commands, "address show dev eth0", json_output=True)
                        batch_end = time.time()
                        verify_identity(name, output)
                        return began, batch_end, time.time()
                    self._ip_batch(node, *commands)
                    return began, time.time()

                combined_times, combined_phase_seconds = timed_phase(configure_combined)
                if self.combine_verify:
                    live_combined_program_verify_seconds = combined_phase_seconds
                    ready_times = {name: v[2] for name,v in combined_times.items()}
                else:
                    live_combined_seconds = combined_phase_seconds
                    ready_times, live_combined_verify_seconds = timed_phase(
                        lambda name: (verify_identity(name), time.time())[1])
                live_combined_launch_skew = max(v[0] for v in combined_times.values()) - min(v[0] for v in combined_times.values())
                live_combined_completion_skew = max(v[1] for v in combined_times.values()) - min(v[1] for v in combined_times.values())
                # No individual address/MAC ACK timestamps inside ip -batch.
                # Integrated verification has no independent programming end.
                self.host_timing_latest = [dict(access_host=name,
                    identity_ip=new_assignment[name][0].split("/")[0],
                    identity_mac=new_assignment[name][1], leaf="leaf" + name[4],
                    old_ip_flush_start_epoch=flush_started[name],
                    combined_program_start_epoch=v[0],
                    combined_program_end_epoch="" if self.combine_verify else v[1],
                    combined_program_verify_end_epoch=v[1] if self.combine_verify else "",
                    local_ready_epoch=ready_times[name]) for name,v in combined_times.items()]
            else:
                if self.live_order == "mac_first":
                    mac_times, mac_seconds = timed_phase(configure_new_mac)
                    ip_times, live_ip_route_seconds = timed_phase(configure_new_ip)
                else:
                    ip_times, live_ip_route_seconds = timed_phase(configure_new_ip)
                    mac_times, mac_seconds = timed_phase(configure_new_mac)
                # Verify only after both global programming barriers have completed.
                ready_times, verify_seconds = timed_phase(lambda name: (verify_identity(name), time.time())[1])
                live_mac_verify_seconds = mac_seconds + verify_seconds
                live_mac_launch_skew = max(v[0] for v in mac_times.values()) - min(v[0] for v in mac_times.values())
                self.host_timing_latest = [dict(access_host=name, identity_ip=new_assignment[name][0].split("/")[0],
                    identity_mac=new_assignment[name][1], leaf="leaf" + name[4],
                    old_ip_flush_start_epoch=flush_started[name],
                    mac_change_start_epoch=v[0], mac_change_end_epoch=v[1],
                    ip_route_start_epoch=ip_times[name][0], ip_route_end_epoch=ip_times[name][1],
                    local_ready_epoch=ready_times[name]) for name,v in mac_times.items()]
            down_seconds = program_seconds = up_seconds = ""
            down_skew = up_skew = ""  # Live mode has no link-down/up commands.

        def announce(name):
            # Best-effort neighbor invalidation and ARP trigger after ALL
            # access interfaces are up. No convergence wait in the hot loop.
            node = self.tgen.net[name]
            node.cmd("ip neigh flush dev eth0 >/dev/null 2>&1 || true")
            node.cmd("ping -n -c 1 -W 1 -I eth0 {} >/dev/null 2>&1 &".format(
                self.gateways[name]))

        # The scalable ring uses one explicitly selected intervention.  Do
        # not inadvertently run the legacy ping in addition to that action.
        self.post_move_latest = []
        action_started = time.time()
        if self.post_move_action is None:
            # Unchanged behavior for legacy tests/other RingMover callers.
            if self.trigger_gateway_ping:
                self._parallel(announce)
        elif self.post_move_action != "none":
            def inject(name):
                new_ip_cidr, new_mac = new_assignment[name]
                ip = new_ip_cidr.split("/")[0]
                gateway = self.gateways[name]
                if self.post_move_action == "garp":
                    # Unsolicited ARP *request* with SPA==TPA==robot IP.
                    command = "arping -U -I eth0 -c 1 -w 1 {}".format(ip)
                elif self.post_move_action == "gateway_arp":
                    # Explicit standard ARP request, no ICMP packet.
                    command = "arping -I eth0 -c 1 -w 1 {}".format(gateway)
                else:  # gateway_ping
                    # Flush cached gateway neighbor to force a fresh ARP
                    # resolution before the single ICMP echo request.
                    command = ("ip neigh flush dev eth0 >/dev/null 2>&1 || true; "
                               "ping -n -c 1 -W 1 -I eth0 {}".format(gateway))
                started = time.time()
                # Non-zero ping/arping exit status can mean no reply, not no
                # packet sent.  Record it but do not stop the stress test.
                output = self.tgen.net[name].cmd(
                    command + " 2>&1; printf '\\n__CAPSTONE_ACTION_RC__=%s\\n' \"$?\"")
                rc = ""
                lines = output.splitlines()
                for line in reversed(lines):
                    if line.startswith("__CAPSTONE_ACTION_RC__="):
                        rc = line.split("=", 1)[1].strip()
                        break
                return {
                    "access_host": name,
                    "robot_ip": ip,
                    "robot_mac": new_mac,
                    "action": self.post_move_action,
                    "gateway": gateway,
                    "start_epoch": round(started, 6),
                    "end_epoch": round(time.time(), 6),
                    "exit_code": rc,
                    "response_excerpt": output[:350].replace("\n", " "),
                }
            # Launch each intervention only after ALL movement interfaces
            # have been reconfigured.  Maximum 32 concurrent actions.
            reports = self._parallel(inject)
            self.post_move_latest = [reports[host] for host in self.slots]
        action_duration = time.time() - action_started
        end = time.time()
        self.assignment = new_assignment
        return {
            "post_move_action": self.post_move_action if self.post_move_action is not None else (
                "gateway_ping_legacy" if self.trigger_gateway_ping else "none"),
            "post_move_attempts": len(self.post_move_latest),
            "post_move_rc_zero": sum(r["exit_code"] == "0" for r in self.post_move_latest),
            "post_move_rc_nonzero": sum(r["exit_code"] not in ("", "0") for r in self.post_move_latest),
            "post_move_action_seconds": round(action_duration, 6) if self.post_move_latest else 0,
            "start_epoch": start,
            "end_epoch": end,
            "apply_seconds": round(end - start, 6),
            "local_identity_verified": int(self.verify_local_state)
                if self.verify_local_state else "",
            "disconnect_phase_seconds": down_seconds,
            "program_phase_seconds": program_seconds,
            "reconnect_verify_phase_seconds": up_seconds,
            "down_launch_skew_seconds": down_skew,
            "up_launch_skew_seconds": up_skew,
            "live_flush_phase_seconds": live_flush_seconds,
            "live_ip_route_phase_seconds": live_ip_route_seconds,
            "live_mac_verify_phase_seconds": live_mac_verify_seconds,
            "live_mac_launch_skew_seconds": live_mac_launch_skew,
            "live_combined_program_phase_seconds": live_combined_seconds,
            "live_combined_launch_skew_seconds": live_combined_launch_skew,
            "live_combined_verify_phase_seconds": live_combined_verify_seconds,
            "live_combined_program_verify_phase_seconds": live_combined_program_verify_seconds,
            "live_combined_completion_skew_seconds": live_combined_completion_skew,
        }

    def identity_location(self):
        return {
            "identity_ip": {name: self.assignment[name][0].split("/")[0]
                            for name in self.slots},
            "identity_mac": {name: self.assignment[name][1]
                             for name in self.slots},
        }


def run_ring_experiment(mover, cycles, interval_seconds, output_dir,
                        baseline_seconds=2.0, recovery_seconds=5.0):
    """One scheduled batch every T seconds. No waiting for route convergence.

    T is start-to-start; if one batch itself exceeds T, log the lateness
    rather than pretending the requested movement rate was achieved.
    """
    if cycles < 1 or interval_seconds <= 0:
        raise ValueError("cycles >=1 and interval_seconds >0 required")
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    rows = []
    position_rows = []
    post_move_rows = []
    host_timing_rows = []
    host_fields = ["cycle", "access_host", "leaf", "identity_ip", "identity_mac", "disconnect_start_epoch", "link_up_command_start_epoch", "link_up_command_end_epoch", "local_ready_epoch", "old_ip_flush_start_epoch", "mac_change_start_epoch", "mac_change_end_epoch", "ip_route_start_epoch", "ip_route_end_epoch", "combined_program_start_epoch", "combined_program_end_epoch", "combined_program_verify_end_epoch"]
    _write_csv(folder / "host_movement_timing.csv", host_timing_rows, host_fields)
    post_move_columns = ["cycle", "access_host", "robot_ip", "robot_mac", "action",
                         "gateway", "start_epoch", "end_epoch", "exit_code",
                         "response_excerpt"]
    _write_csv(folder / "post_move_actions.csv", post_move_rows, post_move_columns)

    def snapshot_positions(cycle, ts):
        for slot, (ip, mac) in sorted(mover.assignment.items()):
            position_rows.append({
                "cycle": cycle, "timestamp_epoch": ts,
                "access_host": slot, "leaf": "leaf" + slot[4],
                "identity_ip": ip.split("/")[0], "identity_mac": mac,
            })
        _write_csv(folder / "identity_positions.csv", position_rows,
                   ["cycle", "timestamp_epoch", "access_host", "leaf",
                    "identity_ip", "identity_mac"])

    baseline_epoch = time.time()
    time.sleep(baseline_seconds)
    snapshot_positions(0, time.time())
    origin = time.monotonic()
    last_start = None
    try:
        for number in range(1, cycles + 1):
            target = origin + (number - 1) * interval_seconds
            delay = target - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            actual_start_mono = time.monotonic()
            row = {
                "cycle": number,
                "robot_count": mover.robot_count,
                "completed_robot_movements": (number - 1) * mover.robot_count,
                "requested_T_seconds": interval_seconds,
                "scheduled_offset_seconds": round((number - 1) * interval_seconds, 6),
                "actual_offset_seconds": round(actual_start_mono - origin, 6),
                "schedule_lag_seconds": round(max(0, actual_start_mono - target), 6),
                "actual_T_seconds": "" if last_start is None else round(actual_start_mono - last_start, 6),
                "success": 0,
                "error": "",
            }
            last_start = actual_start_mono
            try:
                result = mover.step()
                row.update(result)
                row["success"] = 1
                row["completed_robot_movements"] = number * mover.robot_count
            except Exception as exc:
                row["end_epoch"] = time.time()
                row["error"] = repr(exc)
                # Record the ACTUAL local state after a partially failed
                # batch; mover.assignment still describes the previous
                # successfully completed batch in this case.
                debug = {"failed_cycle": number, "error": repr(exc),
                         "timestamp_epoch": time.time(), "hosts": {}}
                for host in mover.slots:
                    try:
                        debug["hosts"][host] = json.loads(
                            mover.tgen.net[host].cmd_raises(
                                "ip -j address show dev eth0"))
                    except Exception as query_exc:
                        debug["hosts"][host] = {"error": repr(query_exc)}
                (folder / "failed_local_identity_state.json").write_text(
                    json.dumps(debug, indent=2))
                rows.append(row)
                break
            rows.append(row)
            for event in mover.post_move_latest:
                post_move_rows.append(dict({"cycle": number}, **event))
            _write_csv(folder / "post_move_actions.csv", post_move_rows, post_move_columns)
            host_timing_rows.extend(dict(cycle=number, **event) for event in mover.host_timing_latest)
            _write_csv(folder / "host_movement_timing.csv", host_timing_rows, host_fields)
            snapshot_positions(number, result["end_epoch"])
            # Flush after each cycle so partial results survive interruptions.
            _write_csv(folder / "cycle_events.csv", rows, CYCLE_COLUMNS)
    finally:
        _write_csv(folder / "cycle_events.csv", rows, CYCLE_COLUMNS)
        # Include BGP processing after last move, even if movement failed.
        time.sleep(max(0, recovery_seconds))
        meta = {
            "robot_count": mover.robot_count,
            "movement_mode": mover.movement_mode,
            "live_order": mover.live_order if mover.movement_mode == "live" else None,
            "execution_backend": mover.execution_backend,
            "movement_workers": mover.workers,
            "combine_verify": mover.combine_verify,
            "cycles_requested": cycles,
            "cycles_completed": sum(r["success"] for r in rows),
            "planned_robot_movements": cycles * mover.robot_count,
            "completed_robot_movements": mover.robot_count * sum(r["success"] for r in rows),
            "requested_T_seconds": interval_seconds,
            "post_move_action": mover.post_move_action if mover.post_move_action is not None
                                else ("gateway_ping_legacy" if mover.trigger_gateway_ping else "none"),
            "baseline_epoch": baseline_epoch,
            "first_scheduled_epoch": rows[0]["start_epoch"] if rows and "start_epoch" in rows[0] else "",
            "end_epoch": time.time(),
            "baseline_seconds": baseline_seconds,
            "recovery_seconds": recovery_seconds,
            "identity_assignment_after_test": mover.identity_location(),
            "experiment_note": "Cycle = one simultaneous-intent clockwise rotation; true physical synchronization is not guaranteed."
        }
        (folder / "ring_metadata.json").write_text(json.dumps(meta, indent=2))
    if not rows or not all(r["success"] for r in rows):
        raise RuntimeError("Ring movement failed; inspect cycle_events.csv")
    return folder / "cycle_events.csv"


CYCLE_COLUMNS = [
    "cycle", "robot_count", "completed_robot_movements", "requested_T_seconds",
    "scheduled_offset_seconds", "actual_offset_seconds", "schedule_lag_seconds",
    "actual_T_seconds", "success", "start_epoch", "end_epoch", "apply_seconds",
    "disconnect_phase_seconds", "program_phase_seconds", "reconnect_verify_phase_seconds",
    "down_launch_skew_seconds", "up_launch_skew_seconds",
    "live_flush_phase_seconds", "live_ip_route_phase_seconds", "live_mac_verify_phase_seconds", "live_mac_launch_skew_seconds",
    "live_combined_program_phase_seconds", "live_combined_launch_skew_seconds", "live_combined_verify_phase_seconds",
    "live_combined_program_verify_phase_seconds", "live_combined_completion_skew_seconds",
    "local_identity_verified", "post_move_action", "post_move_attempts",
    "post_move_rc_zero", "post_move_rc_nonzero", "post_move_action_seconds",
    "error",
]
