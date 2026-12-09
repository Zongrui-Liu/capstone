"""Self-contained tests; no FRR, population module, or root required."""
import csv
import json
import shlex
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace
from ring_mobility import RingMover, run_ring_experiment
from ring_observation import RingObservation
from endpoint_audit import compact_route_keys, audit_endpoints, LEAVES, write_csv


def leaves4():
    return {f'leaf{i}': {'gw':'45.0.0.1','hosts':{f'host{i}1':(f'45.0.0.{i}1/24',f'02:ca:00:00:00:0{i}')}} for i in range(1,5)}

class FakeHost:
    def __init__(self,ip,mac): self.ip=ip; self.mac=mac; self.commands=[]; self.up=True
    def cmd_raises(self,cmd):
        self.commands.append(cmd)
        if cmd.startswith("printf '%s\\n' ") and ' | ip -j -4 -batch -' in cmd:
            lines=shlex.split(cmd.split(' | ip -j -4 -batch -')[0])[2:]
            assert lines[-1]=='address show dev eth0'
            for line in lines[:-1]: self.op(line)
            return json.dumps([dict(address=self.mac,flags=['UP'] if self.up else [],addr_info=[dict(family='inet',local=self.ip.split('/')[0])])])
        elif cmd.startswith("printf '%s\\n' "):
            for line in shlex.split(cmd.split(' | ip -4 -batch -')[0])[2:]: self.op(line)
        elif cmd=='ip -j address show dev eth0':
            return json.dumps([dict(address=self.mac,flags=['UP'] if self.up else [],addr_info=[dict(family='inet',local=self.ip.split('/')[0])])])
        elif cmd.startswith('ip -4 '): self.op(cmd[6:])
        elif cmd.startswith('ip '): self.op(cmd[3:])
        else: raise AssertionError(cmd)
        return ''
    def op(self,cmd):
        if cmd=='addr flush dev eth0' or cmd=='address flush dev eth0': self.ip=''
        elif cmd.startswith('address add '): self.ip=cmd.split()[2]
        elif cmd.startswith('route replace default via '): assert self.ip
        elif cmd.startswith('link set dev eth0 address '): self.mac=cmd.split()[-1]
        else: raise AssertionError('unexpected live operation: '+cmd)

class Tests(unittest.TestCase):
    def setUp(self):
        env=patch.dict('os.environ', {'CAPSTONE_RING_COMBINE_VERIFY':'0', 'CAPSTONE_RING_LIVE_ORDER':'ip_first'})
        env.start(); self.addCleanup(env.stop)

    def test_combined_verification(self):
        leaves=leaves4()
        nodes={n:FakeHost(ip,mac) for spec in leaves.values() for n,(ip,mac) in spec['hosts'].items()}
        with patch.dict('os.environ', {'CAPSTONE_RING_LIVE_ORDER':'ip_first_combined', 'CAPSTONE_RING_COMBINE_VERIFY':'1', 'CAPSTONE_RING_WORKERS':'2'}):
            mover=RingMover(SimpleNamespace(net=nodes),leaves,4,movement_mode='live',execution_backend='batch',verify_local_state=True,post_move_action='none')
        self.assertEqual(mover.workers,2)
        initial=dict(mover.assignment)
        parallel=mover._parallel
        def check_phase(fn):
            if fn.__name__=='configure_combined': self.assertTrue(all(not n.ip for n in nodes.values()))
            return parallel(fn)
        mover._parallel=check_phase
        with tempfile.TemporaryDirectory() as t:
            run_ring_experiment(mover,4,.001,t,baseline_seconds=0,recovery_seconds=0)
            self.assertEqual(mover.assignment,initial)
            self.assertTrue(json.loads((Path(t)/'ring_metadata.json').read_text())['combine_verify'])
            for n in nodes.values():
                self.assertTrue(n.up); self.assertEqual(len(n.commands),8)
                for flush,batch in zip(n.commands[::2],n.commands[1::2]):
                    self.assertEqual(flush,'ip -4 addr flush dev eth0')
                    cmds=shlex.split(batch.split(' | ip -j -4 -batch -')[0])[2:]
                    self.assertEqual(len(cmds),4)
                    self.assertTrue(cmds[0].startswith('address add '))
                    self.assertTrue(cmds[1].startswith('link set dev eth0 address '))
                    self.assertTrue(cmds[2].startswith('route replace default via '))
                    self.assertEqual(cmds[3],'address show dev eth0')
            with open(Path(t)/'host_movement_timing.csv') as f: rows=list(csv.DictReader(f))
            self.assertEqual(len(rows),16)
            for r in rows:
                self.assertFalse(r['combined_program_end_epoch'])
                self.assertLessEqual(float(r['combined_program_start_epoch']),float(r['combined_program_verify_end_epoch']))
                self.assertLessEqual(float(r['combined_program_verify_end_epoch']),float(r['local_ready_epoch']))
            with open(Path(t)/'cycle_events.csv') as f: cycles=list(csv.DictReader(f))
            self.assertTrue(all(r['live_combined_program_verify_phase_seconds'] and not r['live_combined_program_phase_seconds'] and not r['live_combined_verify_phase_seconds'] for r in cycles))
        # A failed verification must prevent assignment commit and post action.
        original=nodes['host11'].cmd_raises
        def bad(cmd):
            output=original(cmd)
            return '[]' if ' | ip -j -4 -batch -' in cmd else output
        nodes['host11'].cmd_raises=bad
        with self.assertRaises(AssertionError): mover.step()
        self.assertEqual(mover.assignment,initial)

    def test_combined_verification_requires_valid_mode(self):
        leaves=leaves4()
        nodes={n:FakeHost(ip,mac) for spec in leaves.values() for n,(ip,mac) in spec['hosts'].items()}
        with patch.dict('os.environ', {'CAPSTONE_RING_LIVE_ORDER':'ip_first_combined', 'CAPSTONE_RING_COMBINE_VERIFY':'1'}):
            with self.assertRaises(ValueError):
                RingMover(SimpleNamespace(net=nodes),leaves,4,movement_mode='live',execution_backend='batch',verify_local_state=False,post_move_action='none')

    def test_live_batch_and_legacy(self):
        leaves=leaves4()
        for backend in ('legacy','batch'):
            nodes={n:FakeHost(ip,mac) for spec in leaves.values() for n,(ip,mac) in spec['hosts'].items()}
            mover=RingMover(SimpleNamespace(net=nodes),leaves,4,movement_mode='live',execution_backend=backend,verify_local_state=True,trigger_gateway_ping=False,post_move_action='none')
            initial=dict(mover.assignment)
            with tempfile.TemporaryDirectory() as t:
                run_ring_experiment(mover,4,.001,t,baseline_seconds=0,recovery_seconds=0)
                self.assertEqual(initial,mover.assignment)
                for node in nodes.values():
                    self.assertEqual(len(node.commands),4*(4 if backend=='batch' else 5))
                    self.assertTrue(node.up)
                    self.assertTrue(all('eth0 down' not in c and 'eth0 up' not in c for c in node.commands))
                with open(Path(t)/'host_movement_timing.csv') as f: rows=list(csv.DictReader(f))
                self.assertEqual(len(rows),16)
                self.assertTrue(all(r['mac_change_end_epoch'] and not r['link_up_command_end_epoch'] for r in rows))
                self.assertTrue(all(float(r['old_ip_flush_start_epoch'])<=float(r['mac_change_start_epoch'])<=float(r['mac_change_end_epoch'])<=float(r['local_ready_epoch']) for r in rows))
    def test_mac_first_phase_barriers(self):
        leaves=leaves4()
        for backend in ('legacy','batch'):
            for order in ('ip_first','mac_first'):
                nodes={n:FakeHost(ip,mac) for spec in leaves.values() for n,(ip,mac) in spec['hosts'].items()}
                with patch.dict('os.environ', {'CAPSTONE_RING_LIVE_ORDER':order}):
                    mover=RingMover(SimpleNamespace(net=nodes),leaves,4,movement_mode='live',execution_backend=backend,verify_local_state=True,trigger_gateway_ping=False,post_move_action='none')
                original=mover._parallel
                def check_phase(fn):
                    if order=='mac_first' and fn.__name__=='configure_new_mac':
                        self.assertTrue(all(not node.ip for node in nodes.values()))
                    if order=='mac_first' and fn.__name__=='configure_new_ip':
                        self.assertEqual({n:node.mac for n,node in nodes.items()}, {n:mac for n,(ip,mac) in mover.rotated().items()})
                    return original(fn)
                mover._parallel=check_phase
                with tempfile.TemporaryDirectory() as t:
                    run_ring_experiment(mover,4,.001,t,baseline_seconds=0,recovery_seconds=0)
                    with open(Path(t)/'host_movement_timing.csv') as f: rows=list(csv.DictReader(f))
                    for cycle in range(1,5):
                        group=[r for r in rows if int(r['cycle'])==cycle]
                        early,late=('mac_change','ip_route') if order=='mac_first' else ('ip_route','mac_change')
                        self.assertLessEqual(max(float(r[early+'_end_epoch']) for r in group),min(float(r[late+'_start_epoch']) for r in group))
                        self.assertLessEqual(max(float(r[late+'_end_epoch']) for r in group),min(float(r['local_ready_epoch']) for r in group))
                    self.assertEqual(json.loads((Path(t)/'ring_metadata.json').read_text())['live_order'],order)
                    self.assertTrue(all(node.up for node in nodes.values()))
                    self.assertTrue(all(len(node.commands)==4*(4 if backend=='batch' else 5) for node in nodes.values()))
    def test_combined_batch_order_barriers_and_action(self):
        leaves=leaves4()
        nodes={n:FakeHost(ip,mac) for spec in leaves.values() for n,(ip,mac) in spec['hosts'].items()}
        with patch.dict('os.environ', {'CAPSTONE_RING_LIVE_ORDER':'ip_first_combined'}):
            mover=RingMover(SimpleNamespace(net=nodes),leaves,4,movement_mode='live',execution_backend='batch',verify_local_state=True,trigger_gateway_ping=False,post_move_action='none')
        initial=dict(mover.assignment)
        original=mover._parallel
        def check_phase(fn):
            if fn.__name__=='configure_combined':
                self.assertTrue(all(not n.ip for n in nodes.values()))
            return original(fn)
        mover._parallel=check_phase
        with tempfile.TemporaryDirectory() as t:
            run_ring_experiment(mover,4,.001,t,baseline_seconds=0,recovery_seconds=0)
            self.assertEqual(initial,mover.assignment)
            self.assertEqual(json.loads((Path(t)/'ring_metadata.json').read_text())['live_order'],'ip_first_combined')
            for node in nodes.values():
                self.assertTrue(node.up)
                self.assertEqual(len(node.commands),12)
                for i in range(0,12,3):
                    self.assertEqual(node.commands[i],'ip -4 addr flush dev eth0')
                    cmds=shlex.split(node.commands[i+1].split(' | ip -4 -batch -')[0])[2:]
                    self.assertEqual(len(cmds),3)
                    self.assertTrue(cmds[0].startswith('address add '))
                    self.assertTrue(cmds[1].startswith('link set dev eth0 address '))
                    self.assertTrue(cmds[2].startswith('route replace default via '))
                    self.assertEqual(node.commands[i+2],'ip -j address show dev eth0')
            with open(Path(t)/'host_movement_timing.csv') as f: rows=list(csv.DictReader(f))
            self.assertEqual(len(rows),16)
            for r in rows:
                self.assertLessEqual(float(r['old_ip_flush_start_epoch']),float(r['combined_program_start_epoch']))
                self.assertLessEqual(float(r['combined_program_start_epoch']),float(r['combined_program_end_epoch']))
                self.assertLessEqual(float(r['combined_program_end_epoch']),float(r['local_ready_epoch']))
                self.assertFalse(r['mac_change_end_epoch'] or r['ip_route_end_epoch'] or r['link_up_command_end_epoch'])
            with open(Path(t)/'cycle_events.csv') as f: cycles=list(csv.DictReader(f))
            self.assertTrue(all(c['live_combined_program_phase_seconds'] and not c['live_mac_verify_phase_seconds'] for c in cycles))
        # Check intervention ordering independently of external arping binary.
        mover.post_move_action='gateway_arp'
        target=mover.rotated()
        def action(cmd):
            self.assertIn('arping -I eth0 -c 1 -w 1',cmd)
            self.assertEqual({n:(v.ip,v.mac) for n,v in nodes.items()},target)
            return '__CAPSTONE_ACTION_RC__=0\n'
        for node in nodes.values(): node.cmd=action
        result=mover.step()
        self.assertEqual(result['post_move_rc_zero'],4)
        self.assertGreaterEqual(min(r['start_epoch'] for r in mover.post_move_latest)+1e-6,max(r['local_ready_epoch'] for r in mover.host_timing_latest))

    def test_combined_rejects_legacy_and_propagates_failure(self):
        leaves=leaves4()
        nodes={n:FakeHost(ip,mac) for spec in leaves.values() for n,(ip,mac) in spec['hosts'].items()}
        with patch.dict('os.environ', {'CAPSTONE_RING_LIVE_ORDER':'ip_first_combined'}):
            with self.assertRaises(ValueError):
                RingMover(SimpleNamespace(net=nodes),leaves,4,movement_mode='live',execution_backend='legacy',post_move_action='none')
            mover=RingMover(SimpleNamespace(net=nodes),leaves,4,movement_mode='live',execution_backend='batch',verify_local_state=True,post_move_action='none')
        initial=dict(mover.assignment)
        original=nodes['host11'].cmd_raises
        def fail(cmd):
            if ' | ip -4 -batch -' in cmd: raise RuntimeError('simulated batch failure')
            return original(cmd)
        nodes['host11'].cmd_raises=fail
        with self.assertRaises(RuntimeError): mover.step()
        self.assertEqual(initial,mover.assignment)
        self.assertTrue(all('ip -j address show dev eth0' not in n.commands for n in nodes.values()))

    def test_combined_audit_timestamps(self):
        from audit_stress import audit
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); mac='02:ca:00:00:00:01'; ip='45.0.0.11'
            (p/'ring_metadata.json').write_text(json.dumps(dict(end_epoch=125,requested_T_seconds=12,live_order='ip_first_combined')))
            write_csv(p/'cycle_events.csv',[dict(cycle=1,start_epoch=100,end_epoch=103,success=1,robot_count=1,apply_seconds=3,actual_T_seconds='',schedule_lag_seconds=0)])
            write_csv(p/'identity_positions.csv',[dict(cycle=0,identity_mac=mac,identity_ip=ip,leaf='leaf1'),dict(cycle=1,identity_mac=mac,identity_ip=ip,leaf='leaf2')])
            write_csv(p/'host_movement_timing.csv',[dict(cycle=1,identity_mac=mac,identity_ip=ip,leaf='leaf2',combined_program_start_epoch=101,combined_program_end_epoch=102,local_ready_epoch=103)])
            write_csv(p/'fabric_samples.csv',[dict(timestamp_epoch=100)])
            write_csv(p/'ring_bgp_type2_events.csv',[dict(direction='outbound',event_type='advertisement',ip_binding='mac_ip',origin_class='local_origin',source_router='leaf2',rd_owner_leaf='leaf2',ip=ip,mac=mac,timestamp_epoch=ts) for ts in (100.5,101.5)])
            audit(p)
            with open(p/'stress_identity_deadlines.csv') as f: r=next(csv.DictReader(f))
            self.assertEqual(float(r['first_local_ad_epoch']),101.5)
            self.assertEqual(float(r['attachment_command_end_epoch']),102)
            self.assertEqual(float(r['ad_minus_combined_program_end_seconds']),-.5)
            self.assertFalse(r['ad_minus_mac_change_end_seconds'])
            write_csv(p/'host_movement_timing.csv',[dict(cycle=1,identity_mac=mac,identity_ip=ip,leaf='leaf2',combined_program_start_epoch=101,combined_program_verify_end_epoch=102.2,local_ready_epoch=103)])
            audit(p)
            with open(p/'stress_identity_deadlines.csv') as f: r=next(csv.DictReader(f))
            self.assertEqual(float(r['first_local_ad_epoch']),101.5)
            self.assertEqual(float(r['attachment_command_end_epoch']),102.2)
            self.assertAlmostEqual(float(r['ad_minus_combined_program_verify_end_seconds']),-.7)
            self.assertFalse(r['ad_minus_combined_program_end_seconds'])
            # Receipt audit likewise excludes any packets before batch launch.
            caps=[]; events=[]
            for leaf in LEAVES:
                for spine in ('spine1','spine2'):
                    name=f'{leaf}-{spine}.pcap'; caps.append(dict(direction='inbound',receiver_router=leaf,source_router=spine,file=name)); (p/(name+'.stderr')).write_text('0 packets dropped by kernel\n')
                if leaf!='leaf2':
                    for binding in ('',ip):
                        for ts in (100.5,101.7):
                            events.append(dict(direction='inbound',source_router='spine1',receiver_router=leaf,rd_owner_leaf='leaf2',mac=mac,ip=binding,event_type='advertisement',timestamp_epoch=ts))
            (p/'capture_manifest.json').write_text(json.dumps(dict(captures=caps)))
            write_csv(p/'ring_bgp_type2_events.csv',events)
            r=audit_endpoints(p)[0]
            self.assertEqual(r['receipt_deadline_status'],'PASS')
            self.assertAlmostEqual(r['last_expected_remote_advertisement_seconds'],1.7)

    def test_inbound_capture_metadata(self):
        with tempfile.TemporaryDirectory() as t:
            obs=RingObservation(None,t,t,[],capture_leaf_ingress=True)
            calls=[]; obs._launch=lambda node,argv,stderr: calls.append((node,argv))
            obs._pcap('leaf5','eth-spine1',inbound=True)
            self.assertEqual(obs.captures[0]['source_router'],'spine1')
            self.assertEqual(obs.captures[0]['receiver_router'],'leaf5')
            self.assertIn('in',calls[0][1]); self.assertTrue(obs.captures[0]['file'].endswith('_in.pcap'))
    def test_schema(self):
        m='02:ca:00:00:00:01'; ip='45.0.0.11'
        r={'numPrefix':2,'10.0.0.1:1000':{f'[2]:[0]:[48]:[{m}]:[0]':{},f'[2]:[0]:[48]:[{m}]:[32]:[{ip}]':{}}}
        self.assertEqual(compact_route_keys(r)['keys'],[['leaf1',m,''],['leaf1',m,ip]])
        self.assertFalse(compact_route_keys({'numPrefix':2})['ok'])
    def test_endpoint_deadline_and_rib(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t); m='02:ca:00:00:00:01'; ip='45.0.0.11'; captures=[]
            for l in LEAVES:
                for spine in ('spine1','spine2'):
                    name=f'{l}-{spine}.pcap'; captures.append(dict(direction='inbound',receiver_router=l,source_router=spine,file=name)); (p/(name+'.stderr')).write_text('0 packets dropped by kernel\n')
            (p/'capture_manifest.json').write_text(json.dumps(dict(captures=captures)))
            (p/'ring_metadata.json').write_text(json.dumps(dict(end_epoch=125,requested_T_seconds=12)))
            write_csv(p/'cycle_events.csv',[dict(cycle=1,start_epoch=100,end_epoch=102,success=1,robot_count=1)])
            write_csv(p/'identity_positions.csv',[dict(cycle=0,identity_mac=m,identity_ip=ip,leaf='leaf1'),dict(cycle=1,identity_mac=m,identity_ip=ip,leaf='leaf2')])
            events=[]
            for receiver in LEAVES:
                for binding in ('',ip):
                    for owner,event in (('leaf2','advertisement'),('leaf1','withdrawal')):
                        if receiver!=owner:
                            events.append(dict(direction='inbound',source_router='spine1',receiver_router=receiver,rd_owner_leaf=owner,mac=m,ip=binding,event_type=event,timestamp_epoch=104 if receiver!='leaf5' else 105))
            write_csv(p/'ring_bgp_type2_events.csv',events)
            with (p/'evpn_route_keys.jsonl').open('w') as f:
                for l in LEAVES:
                    for owner,ts in [('leaf1',99),('leaf2',109)]:
                        f.write(json.dumps(dict(leaf=l,start_epoch=ts-.1,end_epoch=ts,ok=True,keys=[[owner,m,''],[owner,m,ip]]))+'\n')
            r=audit_endpoints(p)[0]
            self.assertEqual(r['receipt_deadline_status'],'PASS'); self.assertEqual(r['last_expected_remote_ad_and_withdrawal_seconds'],5)
            self.assertEqual(r['rib_observation_status'],'OBSERVED_ALL_CORRECT'); self.assertEqual(r['rib_all_correct_observed_seconds'],9)
            # A late receipt misses deadline; last completion still measured in recovery.
            events[-2]['timestamp_epoch']=113; write_csv(p/'ring_bgp_type2_events.csv',events)
            r=audit_endpoints(p)[0]; self.assertEqual(r['receipt_deadline_status'],'MISS'); self.assertEqual(r['last_expected_remote_advertisement_seconds'],13)
            # A missing capture must never be interpreted as zero received.
            (p/'capture_manifest.json').write_text(json.dumps(dict(captures=captures[:-1])))
            r=audit_endpoints(p)[0]; self.assertEqual(r['receipt_deadline_status'],'UNKNOWN'); self.assertEqual(r['robots_all_remote_advertisements_by_T'],'')

if __name__=='__main__': unittest.main(verbosity=2)
