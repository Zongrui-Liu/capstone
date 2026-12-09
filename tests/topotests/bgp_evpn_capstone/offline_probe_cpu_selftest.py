"""Offline checks; live ICMP/MuNet validation is a separate prerequisite."""
import csv
from pathlib import Path
import socket
import struct
import tempfile
import time
import unittest
from unittest.mock import patch
from cpu_monitor import CpuMonitor, usage
from probe_worker import PersistentIcmp
from summarize_probe_cpu import summarize

class FakeSocket:
    def bind(self, addr): pass
    def getsockname(self): return ('0.0.0.0',1234)
    def sendto(self, data, addr):
        self.request=data; self.ip=addr[0]
    def settimeout(self, seconds): pass
    def recvfrom(self, count):
        # Echo reply uses same identifier, sequence, payload.
        return bytes([0,0])+self.request[2:],(self.ip,0)
    def close(self): pass

class ProbeCpuTests(unittest.TestCase):
    @patch('probe_worker.socket.socket',return_value=FakeSocket())
    def test_reply(self, _):
        p=PersistentIcmp('45.0.0.11')
        self.assertEqual(p.probe()[0],1)
        self.assertEqual(p.probe()[0],1)
        self.assertEqual(p.seq,2)
        p.close()

    @patch('probe_worker.socket.socket',return_value=FakeSocket())
    def test_timeout(self, sock):
        p=PersistentIcmp('45.0.0.11')
        with patch.object(p.sock,'recvfrom',side_effect=socket.timeout):
            self.assertEqual(p.probe(),(0,''))
        p.close()

    @patch('probe_worker.socket.socket',return_value=FakeSocket())
    def test_stale_reply(self, sock):
        p=PersistentIcmp('45.0.0.11')
        with patch.object(p.sock,'recvfrom',side_effect=[(struct.pack('!BBHHH',0,0,0,1234,0)+bytes(56),('45.0.0.11',0)),socket.timeout()]):
            self.assertEqual(p.probe(),(0,''))
        p.close()

    def test_cpu_math(self):
        self.assertEqual(usage([0]*8,[20,0,10,60,5,0,0,5]),(30,5,5))

    def test_monitor_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            monitor=CpuMonitor(folder,0.15); monitor.start()
            deadline=time.monotonic()+5
            while monitor.count<2 and not monitor.error and time.monotonic()<deadline:
                time.sleep(.05)
            monitor.stop()
            self.assertIsNone(monitor.error)
            self.assertGreaterEqual(monitor.count,2)
            with (folder/'cpu_samples.csv').open() as f:
                cpu=list(csv.DictReader(f))
            lo=float(cpu[0]['start_epoch']); hi=float(cpu[-1]['end_epoch'])
            (folder/'cycle_events.csv').write_text('start_epoch,end_epoch,requested_T_seconds,apply_seconds\n'+f'{lo},{hi},{hi-lo},{hi-lo}\n')
            report=summarize(folder)
            self.assertIsNotNone(report['cpu']['system_busy_pct'])
            self.assertEqual(report['probe_attempts'],0)
            self.assertGreater(report['window_seconds'],0)

if __name__=='__main__': unittest.main(verbosity=2)
