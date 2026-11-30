"""Offline tests for prefix-only / optional queue instrumentation."""
import csv
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from ring_observation import RingObservation, parse_ss_queues
from ring_mobility import RingMover, run_ring_experiment
from offline_post_move_selftest import Topology
from robot_population import make_leaves


class MeasurementTests(unittest.TestCase):
    def test_ss_both_formats_and_non_bgp(self):
        self.assertEqual(parse_ss_queues('ESTAB 3 5 10.0.0.1:179 10.0.0.2:1234\n'
                                        '2 7 [fe80::1%eth0]:179 [fe80::2]:1234\n'
                                        '0 9 10.0.0.1:22 10.0.0.2:4000\n'), (5,12,2))
        self.assertEqual(parse_ss_queues(''), (0,0,0))

    def test_sweep_queries_only_five_leaves(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []
            tgen=SimpleNamespace(net={},gears={})
            obs=RingObservation(tgen,tmp,tmp,[])
            obs.started_epoch=time.time()
            def query(name, cmd, isjson):
                calls.append((name,cmd))
                if name=='leaf5': obs.stop_event.set()
                return {'numPrefix':0}
            tgen.gears={name:SimpleNamespace(vtysh_cmd=lambda cmd,isjson,name=name:query(name,cmd,isjson))
                        for name in ('leaf1','leaf2','leaf3','leaf4','leaf5')}
            obs._sample_loop()
            with open(Path(tmp)/'fabric_samples.csv') as f: row=next(csv.DictReader(f))
            self.assertEqual(len(calls),5)
            self.assertTrue(all(cmd=='show bgp l2vpn evpn route type macip json' for _,cmd in calls))
            self.assertNotIn('bgp_tcp_established_sockets',row)
            self.assertNotIn('leaf5_total_evpn_prefix_count',row)
            self.assertEqual(row['leaf1_type2_prefix_count'],'0')
            self.assertGreaterEqual(float(row['leaf5_type2_prefix_count_end_epoch']),float(row['leaf5_type2_prefix_count_start_epoch']))
            self.assertEqual(obs.tcp_queue_seconds,0)
            self.assertFalse((Path(tmp)/'tcp_queue_samples.csv').exists())
            self.assertFalse((Path(tmp)/'cpu_samples.csv').exists())

    def test_separate_queue_sampler(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls=[]
            tgen=SimpleNamespace(net={},gears={})
            obs=RingObservation(tgen,tmp,tmp,[],tcp_queue_seconds=1)
            obs.started_epoch=time.time()
            def query(cmd):
                calls.append(cmd)
                if len(calls)==7: obs.stop_event.set()
                return '0 0 10.0.0.1:179 10.0.0.2:1234'
            tgen.net={name:SimpleNamespace(cmd_raises=query) for name in ('leaf1','leaf2','leaf3','leaf4','leaf5','spine1','spine2')}
            obs._queue_loop()
            with open(Path(tmp)/'tcp_queue_samples.csv') as f: row=next(csv.DictReader(f))
            self.assertEqual(len(calls),7)
            self.assertEqual(row['bgp_tcp_established_sockets'],'7')
            self.assertEqual(row['bgp_tcp_sendq_bytes_total'],'0')
            self.assertFalse((Path(tmp)/'fabric_samples.csv').exists())

    def test_per_host_timing(self):
        leaves=make_leaves(4)
        mover=RingMover(Topology(leaves),leaves,4,trigger_gateway_ping=False,post_move_action='none')
        with tempfile.TemporaryDirectory() as tmp:
            run_ring_experiment(mover,2,.01,tmp,baseline_seconds=0,recovery_seconds=0)
            with open(Path(tmp)/'host_movement_timing.csv') as f: rows=list(csv.DictReader(f))
            self.assertEqual(len(rows),8)
            for row in rows:
                self.assertLessEqual(float(row['disconnect_start_epoch']),float(row['link_up_command_start_epoch']))
                self.assertLessEqual(float(row['link_up_command_end_epoch']),float(row['local_ready_epoch']))

if __name__=='__main__': unittest.main(verbosity=2)
