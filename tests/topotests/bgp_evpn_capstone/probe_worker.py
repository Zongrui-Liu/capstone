"""Run a sequence of independent timestamped ICMP probes *inside* a MuNet host.

Each row represents one attempted probe (not an inferred ping loss interval).
Usage: python3 -u probe_worker.py <robot_ip> <output.csv> [interval_seconds]
"""
import csv
import re
import signal
import socket
import struct
import subprocess
import sys
import time

RUNNING = True
RTT = re.compile(r"\btime[=<]([0-9.]+)\s*ms")


def stop(_signal, _frame):
    global RUNNING
    RUNNING = False


class PersistentIcmp:
    """One Linux ICMP datagram socket, sequential attempts, 56-byte payload."""
    def __init__(self, ip):
        self.ip = ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        try:
            self.sock.bind(('0.0.0.0', 0))
            self.ident = self.sock.getsockname()[1]
        except BaseException:
            self.sock.close()
            raise
        self.seq = 0

    def close(self):
        self.sock.close()

    def probe(self):
        self.seq = (self.seq + 1) & 0xffff
        payload = struct.pack('!Q', time.monotonic_ns()) + bytes(48)
        packet = struct.pack('!BBHHH', 8, 0, 0, self.ident, self.seq) + payload
        start = time.monotonic()
        deadline = start + 1.0
        try:
            self.sock.sendto(packet, (self.ip, 0))
            while RUNNING:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self.sock.settimeout(remaining)
                data, source = self.sock.recvfrom(2048)
                end = time.monotonic()
                if end > deadline:
                    break
                if len(data) < 8 or source[0] != self.ip:
                    continue
                typ, code, _, ident, seq = struct.unpack('!BBHHH', data[:8])
                if (typ, code, ident, seq) == (0, 0, self.ident, self.seq) and data[8:] == payload:
                    return 1, '{:.3f}'.format(1000*(end-start))
        except OSError:
            # Includes timeout and network-unreachable errors. Match the old
            # worker's failed-attempt row; socket creation errors fail startup.
            pass
        return 0, ''


def main(ip, path, interval, mode='subprocess'):
    if interval <= 0 or mode not in ('subprocess','persistent'):
        raise ValueError('invalid probe interval or mode')
    persistent = PersistentIcmp(ip) if mode == 'persistent' else None
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    with open(path, "w", newline="", buffering=1) as out:
        writer = csv.writer(out)
        writer.writerow(["probe_start_epoch", "probe_end_epoch", "success", "rtt_ms"])
        while RUNNING:
            t0 = time.time()
            try:
                if persistent is not None:
                    success, rtt = persistent.probe()
                else:
                    result = subprocess.run(
                        ["ping", "-n", "-c", "1", "-W", "1", ip],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, timeout=2.5, check=False,
                    )
                    success = int(result.returncode == 0)
                    match = RTT.search(result.stdout)
                    rtt = match.group(1) if success and match else ""
            except subprocess.TimeoutExpired:
                success, rtt = 0, ""
            t1 = time.time()
            if persistent is not None and not RUNNING:
                break  # don't classify an interrupted attempt as loss
            writer.writerow(["{:.6f}".format(t0), "{:.6f}".format(t1), success, rtt])
            out.flush()
            delay = max(0, interval - (time.time() - t0))
            if delay and RUNNING:
                time.sleep(delay)
    if persistent is not None:
        persistent.close()


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4, 5):
        raise SystemExit("Usage: probe_worker.py <IP> <output.csv> [interval_seconds] [subprocess|persistent]")
    main(sys.argv[1], sys.argv[2], float(sys.argv[3]) if len(sys.argv) >= 4 else 0.2,
         sys.argv[4] if len(sys.argv) == 5 else 'subprocess')
