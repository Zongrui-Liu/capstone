import tempfile
import unittest
from pathlib import Path
from run_ring import parser, resolve

class DefaultsTests(unittest.TestCase):
    def resolve(self, argv, env=None):
        return resolve(parser().parse_args(argv), env or {}, Path('/tmp/capstone'), 'STAMP')

    def test_profile(self):
        c,d = self.resolve(['200'])
        self.assertEqual((d['moving_robots'],d['effective_workers']), (200,200))
        self.assertEqual([c[k] for k in ('CAPSTONE_RING_CYCLES','CAPSTONE_RING_T','CAPSTONE_RING_COMBINE_VERIFY','CAPSTONE_RING_PROBE_BACKEND','CAPSTONE_RING_CPU_SAMPLE')], ['4','12.0','1','persistent','1.0'])
    def test_workers_follow_moving_population(self):
        for n in (4, 48, 100, 200, 300, 500):
            with self.subTest(n=n):
                c,d = self.resolve([str(n)])
                self.assertEqual(c['CAPSTONE_RING_WORKERS'],str(n))
                self.assertEqual(d['effective_workers'],n)
                self.assertEqual(c['CAPSTONE_RING_CYCLES'],'4')
        c,d = self.resolve(['200','--moving','48'])
        self.assertEqual((c['CAPSTONE_RING_WORKERS'],d['effective_workers']),('48',48))
        c,d = self.resolve(['48'], {'CAPSTONE_EXTRA_PER_LEAF':'1'})
        self.assertEqual((c['CAPSTONE_RING_WORKERS'],d['effective_workers']),('52',52))
    def test_worker_override_precedence(self):
        c,d = self.resolve(['200'], {'CAPSTONE_RING_WORKERS':'64'})
        self.assertEqual(d['effective_workers'],64)
        c,d = self.resolve(['200','--set','CAPSTONE_RING_WORKERS=96'], {'CAPSTONE_RING_WORKERS':'64'})
        self.assertEqual(d['effective_workers'],96)
        c,d = self.resolve(['200','--workers','128','--set','CAPSTONE_RING_WORKERS=96'], {'CAPSTONE_RING_WORKERS':'64'})
        self.assertEqual(d['effective_workers'],128)
    def test_overrides(self):
        c,d = self.resolve(['200','4','6','--workers','128','--moving','48','--set','CAPSTONE_RING_ENABLE_PROBES=0'], {'CAPSTONE_RING_WORKERS':'64'})
        self.assertEqual((c['CAPSTONE_RING_RECOVERY'],c['CAPSTONE_RING_ENABLE_PROBES'],d['effective_workers']), ('6.0','0',48))
    def test_extra(self):
        c,d = self.resolve(['48'], {'CAPSTONE_EXTRA_PER_LEAF':'1'})
        self.assertEqual(d['moving_robots'],52)
    def test_legacy(self):
        for key,val in [('CAPSTONE_RING_EXEC_BACKEND','legacy'),('CAPSTONE_RING_MOVE_MODE','down_up'),('CAPSTONE_RING_LIVE_ORDER','mac_first')]:
            c,_=self.resolve(['4','--set',key+'='+val])
            self.assertEqual(c['CAPSTONE_RING_COMBINE_VERIFY'],'0')
    def test_invalid(self):
        for args in (['5'], ['4','--moving','8'], ['4','0'], ['4','8','nan'], ['4','--set','CAPSTONE_RING_CPU_SAMPLE=-1'], ['4','--set','CAPSTONE_RING_COMBINE_VERIFY=1','--set','CAPSTONE_RING_MOVE_MODE=down_up'], ['4','--set','TYPO=1'], ['4','--set','CAPSTONE_LEAF_ARP_ACCEPT=0']):
            with self.subTest(args=args), self.assertRaises(ValueError): self.resolve(args)
    def test_output(self):
        c,_=self.resolve(['4','4','12'])
        self.assertTrue(c['CAPSTONE_RING_OUTPUT_DIR'].endswith('ring_4robots_4cycles_T12p0_STAMP'))
    def test_precedence(self):
        c,_=self.resolve(['4','4','--set','CAPSTONE_RING_CYCLES=5'], {'CAPSTONE_RING_CYCLES':'6'})
        self.assertEqual(c['CAPSTONE_RING_CYCLES'],'4')

if __name__=='__main__': unittest.main()
