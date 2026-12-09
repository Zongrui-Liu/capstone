"""Scoped BGP PCAP, controller probes, route snapshots, and TCP queue sampling.

Queue values are TCP socket byte counts from `ss`, not FRR bgpd internal
update-queue depth. They are not the # of queued BGP messages.
"""
import csv
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time


ROBOT_LEAVES = ("leaf1", "leaf2", "leaf3", "leaf4")
SPINES = ("spine1", "spine2")


def parse_ss_queues(output):
    """Parse Linux `ss -Htn state established` lines for TCP BGP :179 only.

    Columns usually: ESTAB Recv-Q Send-Q Local Address:Port Peer Address:Port.
    """
    receive = send = connections = 0
    for line in output.splitlines():
        parts = line.split()
        # ss with a state filter may omit the state column entirely.
        if parts and parts[0] == "ESTAB":
            parts = parts[1:]
        if len(parts) < 4 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        if parts[2].rsplit(":", 1)[-1] != "179" and parts[3].rsplit(":", 1)[-1] != "179":
            continue
        receive += int(parts[0])
        send += int(parts[1])
        connections += 1
    return receive, send, connections


class RingObservation:
    def __init__(self, tgen, folder, script_dir, robot_ips,
                 sample_seconds=0.5, probe_interval_seconds=0.2,
                 capture_spine_egress=False, enable_controller_probes=False,
                 capture_access_arp=False, capture_leaf_arp=False, tcp_queue_seconds=0,
                 capture_leaf_ingress=False, record_route_keys=False):
        self.tgen = tgen
        self.folder = Path(folder)
        self.script_dir = Path(script_dir)
        self.robot_ips = tuple(robot_ips)
        self.sample_seconds = sample_seconds
        self.probe_interval_seconds = probe_interval_seconds
        self.capture_spine_egress = capture_spine_egress
        self.capture_leaf_ingress = capture_leaf_ingress
        self.record_route_keys = record_route_keys
        self.enable_controller_probes = enable_controller_probes
        self.capture_access_arp = capture_access_arp
        self.capture_leaf_arp = capture_leaf_arp
        self.arp_captures = []
        self.processes = []
        self.open_files = []
        self.captures = []
        self.stop_event = threading.Event()
        self.sampler = None
        self.sample_errors = []
        self.sample_count = 0
        self.tcp_queue_seconds = tcp_queue_seconds
        self.queue_thread = None
        self.queue_errors = []
        self.queue_count = 0
        self.probe_backend = os.environ.get("CAPSTONE_RING_PROBE_BACKEND", "subprocess").strip().lower()
        self.cpu_seconds = float(os.environ.get("CAPSTONE_RING_CPU_SAMPLE", "0"))
        self.cpu_monitor = None
        self.old_ping_group_range = None

    def _launch(self, node, argv, stderr_path):
        handle = stderr_path.open("w")
        try:
            process = self.tgen.gears[node].popen(
                argv, stdout=subprocess.DEVNULL, stderr=handle)
        except Exception:
            handle.close()
            raise
        self.processes.append((node, process))
        self.open_files.append(handle)

    def _pcap(self, node, interface, inbound=False):
        peer = interface.removeprefix("eth-")
        name = "bgp_{}_{}{}.pcap".format(node, interface, "_in" if inbound else "")
        self._launch(node, [
            "tcpdump", "-n", "-i", interface, "-Q", "in" if inbound else "out",
            "-s", "0", "-U", "-w", str(self.folder / name), "tcp port 179",
        ], self.folder / (name + ".stderr"))
        self.captures.append({
            "source_router": peer if inbound else node, "interface": interface,
            "direction": "inbound" if inbound else "outbound", "file": name,
            "capture_node": node, "receiver_router": node if inbound else peer,
        })

    def __enter__(self):
        self.folder.mkdir(parents=True, exist_ok=True)
        if not shutil.which("tcpdump"):
            raise RuntimeError("tcpdump not found in FRR container")
        if self.tcp_queue_seconds > 0 and not shutil.which("ss"):
            raise RuntimeError("ss not found; install iproute2")
        if self.tcp_queue_seconds < 0:
            raise ValueError("TCP queue interval must be >= 0")
        if self.sample_seconds <= 0 or self.probe_interval_seconds <= 0:
            raise ValueError("Sampling intervals must be positive")
        if self.probe_backend not in ("subprocess", "persistent"):
            raise ValueError("CAPSTONE_RING_PROBE_BACKEND must be subprocess or persistent")
        if not (self.cpu_seconds >= 0 and self.cpu_seconds < float("inf")):
            raise ValueError("CAPSTONE_RING_CPU_SAMPLE must be finite and >= 0")
        try:
            for leaf in ROBOT_LEAVES:
                for spine in SPINES:
                    self._pcap(leaf, "eth-" + spine)
            if self.capture_leaf_ingress:
                for leaf in (*ROBOT_LEAVES, "leaf5"):
                    for spine in SPINES:
                        self._pcap(leaf, "eth-" + spine, inbound=True)
            if self.capture_access_arp:
                for leaf in ROBOT_LEAVES:
                    # The rotating robot is on host{N}1, one per leaf.
                    interface = "eth-host" + leaf[-1] + "1"
                    name = "arp_{}_{}.pcap".format(leaf, interface)
                    self._launch(leaf, [
                        "tcpdump", "-n", "-i", interface,
                        "-s", "0", "-U", "-w",
                        str(self.folder / name), "arp",
                    ], self.folder / (name + ".stderr"))
                    self.arp_captures.append({
                        "leaf": leaf, "interface": interface, "file": name
                    })
            if self.capture_leaf_arp:
                # For arbitrary scalable robot count, record access-side ARP
                # on ALL leaf interfaces (not only eth-hostX1).
                for leaf in ROBOT_LEAVES:
                    name = "arp_{}_any.pcap".format(leaf)
                    self._launch(leaf, [
                        "tcpdump", "-n", "-i", "any", "-Q", "in",
                        "-s", "0", "-U", "-w", str(self.folder / name), "arp",
                    ], self.folder / (name + ".stderr"))
                    self.arp_captures.append({
                        "leaf": leaf, "interface": "any", "direction": "inbound",
                        "file": name
                    })
            if self.capture_spine_egress:
                # Include both directed ends of ALL ten physical spine-leaf
                # links. The default already captures eight leaf->spine ends.
                for spine in SPINES:
                    self._pcap("leaf5", "eth-" + spine)
                for spine in SPINES:
                    for leaf in (*ROBOT_LEAVES, "leaf5"):
                        self._pcap(spine, "eth-" + leaf)

            if self.enable_controller_probes:
                probe_script = self.script_dir / "probe_worker.py"
                if not probe_script.is_file():
                    raise FileNotFoundError("Missing probe_worker.py: " + str(probe_script))
                if self.probe_backend == "persistent":
                    # Linux ICMP datagram sockets need a permitted group even
                    # when the process is root. Change only the isolated
                    # controller network namespace, and restore on exit.
                    controller = self.tgen.net["controller"]
                    old = controller.cmd_raises("sysctl -n net.ipv4.ping_group_range").strip().split()
                    if len(old) != 2:
                        raise RuntimeError("Cannot read controller ping_group_range")
                    low, high = map(int, old)
                    gid = os.getegid()
                    if not low <= gid <= high:
                        self.old_ping_group_range = (low, high)
                        controller.cmd_raises('sysctl -w "net.ipv4.ping_group_range={} {}"'.format(gid, gid))
                for ip in self.robot_ips:
                    self._launch("controller", [
                        sys.executable, "-u", str(probe_script), ip,
                        str(self.folder / ("controller_probe_" + ip + ".csv")),
                        str(self.probe_interval_seconds), self.probe_backend,
                    ], self.folder / ("controller_probe_" + ip + ".stderr"))
            time.sleep(0.6)
            exited = [node for node, p in self.processes if p.poll() is not None]
            if exited:
                raise RuntimeError("One or more captures/probes exited on: " + ", ".join(exited))
            self.started_epoch = time.time()
            manifest = {
                "captures": self.captures,
                "arp_captures": self.arp_captures,
                "capture_leaf_arp": self.capture_leaf_arp,
                "capture_leaf_ingress": self.capture_leaf_ingress,
                "record_route_keys": self.record_route_keys,
                "probe_ips": list(self.robot_ips) if self.enable_controller_probes else [],
                "controller_probes_enabled": self.enable_controller_probes,
                "scope": "leaf1-4 outbound to both spines" + (
                    " AND leaf5 outbound to both spines AND spine1-2 outbound to all 5 leaves" if self.capture_spine_egress else "") + (" AND all five leaves inbound from both spines" if self.capture_leaf_ingress else ""),
                "tcp_queue_note": "ss TCP Send-Q and Recv-Q bytes, NOT FRR's internal BGP queue",
                "started_epoch": self.started_epoch,
                "requested_sample_seconds": self.sample_seconds,
                "prefix_sampler": "five_leaves_type2_only",
                "tcp_queue_enabled": self.tcp_queue_seconds > 0,
                "tcp_queue_sample_seconds": self.tcp_queue_seconds,
                "probe_interval_seconds": self.probe_interval_seconds,
                "probe_backend": self.probe_backend if self.enable_controller_probes else "disabled",
                "cpu_sample_seconds": self.cpu_seconds,
                "controller_ping_group_range_original": self.old_ping_group_range,
            }
            (self.folder / "capture_manifest.json").write_text(json.dumps(manifest, indent=2))
            if self.record_route_keys:
                (self.folder / "evpn_route_keys.jsonl").write_text("")
            self.stop_event.clear()
            self.sampler = threading.Thread(target=self._sample_loop, daemon=True)
            self.sampler.start()
            if self.cpu_seconds > 0:
                from cpu_monitor import CpuMonitor
                self.cpu_monitor = CpuMonitor(self.folder, self.cpu_seconds)
                self.cpu_monitor.start()
            if self.tcp_queue_seconds > 0:
                self.queue_thread = threading.Thread(target=self._queue_loop, daemon=True)
                self.queue_thread.start()
            return self
        except Exception:
            self.__exit__(None, None, None)
            raise

    def _sample_loop(self):
        path = self.folder / "fabric_samples.csv"
        leaves = (*ROBOT_LEAVES, "leaf5")
        keys = [leaf + "_type2_prefix_count" for leaf in leaves]
        fields = ["timestamp_epoch", "elapsed_seconds", "sample_end_epoch",
                  "sample_duration_seconds"] + keys
        fields += [key + suffix for key in keys for suffix in ("_start_epoch", "_end_epoch")]
        with path.open("w", newline="", buffering=1) as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            while not self.stop_event.is_set():
                t0 = time.time()
                mono = time.monotonic()
                row = {"timestamp_epoch": t0, "elapsed_seconds": t0-self.started_epoch}
                for key in keys:
                    leaf = key.split("_")[0]
                    if self.stop_event.is_set():
                        break
                    cmd = "show bgp l2vpn evpn route type macip json"
                    row[key + "_start_epoch"] = time.time()
                    try:
                        response = self.tgen.gears[leaf].vtysh_cmd(cmd, isjson=True)
                        count = response.get("numPrefix")
                        if not isinstance(count, int) or count < 0:
                            raise ValueError("missing/invalid numPrefix")
                        row[key] = count
                        if self.record_route_keys:
                            from endpoint_audit import compact_route_keys
                            snap = compact_route_keys(response)
                            snap.update(leaf=leaf, start_epoch=row[key+"_start_epoch"], end_epoch=time.time())
                            with (self.folder / "evpn_route_keys.jsonl").open("a", buffering=1) as log:
                                log.write(json.dumps(snap, separators=(",", ":")) + "\n")
                    except Exception as exc:
                        row[key] = ""
                        if len(self.sample_errors) < 20:
                            self.sample_errors.append(key + ": " + str(exc))
                    finally:
                        row[key + "_end_epoch"] = time.time()
                row["sample_end_epoch"] = time.time()
                row["sample_duration_seconds"] = time.monotonic() - mono
                writer.writerow(row)
                self.sample_count += 1
                self.stop_event.wait(max(0.0, self.sample_seconds - (time.monotonic() - mono)))

    def _queue_loop(self):
        """Optional independent, slower socket sampler; never blocks prefix sweep."""
        fields = ["timestamp_epoch", "elapsed_seconds", "queue_end_epoch",
                  "queue_routers_ok", "bgp_tcp_recvq_bytes_total",
                  "bgp_tcp_sendq_bytes_total", "bgp_tcp_established_sockets"]
        with (self.folder / "tcp_queue_samples.csv").open("w", newline="", buffering=1) as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            while not self.stop_event.is_set():
                t0, mono = time.time(), time.monotonic()
                received = sent = sessions = ok = 0
                for router in (*ROBOT_LEAVES, *SPINES, "leaf5"):
                    if self.stop_event.is_set():
                        break
                    try:
                        output = self.tgen.net[router].cmd_raises("ss -Htn state established")
                        rq, sq, count = parse_ss_queues(output)
                        received += rq; sent += sq; sessions += count; ok += 1
                    except Exception as exc:
                        if len(self.queue_errors) < 20:
                            self.queue_errors.append("ss {}: {}".format(router, exc))
                writer.writerow(dict(timestamp_epoch=t0, elapsed_seconds=t0-self.started_epoch,
                    queue_end_epoch=time.time(), queue_routers_ok=ok,
                    bgp_tcp_established_sockets=sessions if ok == 7 else "",
                    bgp_tcp_recvq_bytes_total=received if ok == 7 and sessions else "",
                    bgp_tcp_sendq_bytes_total=sent if ok == 7 and sessions else ""))
                self.queue_count += 1
                self.stop_event.wait(max(0, self.tcp_queue_seconds-(time.monotonic()-mono)))

    def __exit__(self, typ, exc, tb):
        self.stop_event.set()
        if self.cpu_monitor:
            self.cpu_monitor.stop()
        sampler_still_running = False
        queue_still_running = False
        if self.queue_thread:
            self.queue_thread.join(timeout=5)
            queue_still_running = self.queue_thread.is_alive()
        if self.sampler:
            self.sampler.join(timeout=5)
            sampler_still_running = self.sampler.is_alive()
            self.sampler = None
        for _, p in self.processes:
            if p.poll() is None:
                p.terminate()
        for _, p in self.processes:
            try:
                p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2)
        for handle in self.open_files:
            handle.close()
        self.processes.clear()
        self.open_files.clear()
        ping_range_restore_error = None
        if self.old_ping_group_range is not None:
            try:
                self.tgen.net["controller"].cmd_raises('sysctl -w "net.ipv4.ping_group_range={} {}"'.format(*self.old_ping_group_range))
            except Exception as exc:
                ping_range_restore_error = repr(exc)
            self.old_ping_group_range = None
        (self.folder / "observation_status.json").write_text(json.dumps({
            "samples": self.sample_count,
            "sample_errors": self.sample_errors,
            "sampler_still_running_at_shutdown": sampler_still_running,
            "queue_samples": self.queue_count,
            "queue_errors": self.queue_errors,
            "queue_sampler_still_running_at_shutdown": queue_still_running,
            "cpu_samples": self.cpu_monitor.count if self.cpu_monitor else 0,
            "cpu_error": self.cpu_monitor.error if self.cpu_monitor else None,
            "ping_range_restore_error": ping_range_restore_error,
        }, indent=2))
        return False
