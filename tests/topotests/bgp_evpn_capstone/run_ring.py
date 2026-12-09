#!/usr/bin/env python3
"""Ring-only experiment defaults. Run from the installed capstone test directory."""
import argparse
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shlex
import subprocess
import sys

PROFILE = {
    'CAPSTONE_EXTRA_PER_LEAF': '0',
    'CAPSTONE_RING_CYCLES': '4',
    'CAPSTONE_RING_T': '12.0',
    'CAPSTONE_RING_MOVE_MODE': 'live',
    'CAPSTONE_RING_EXEC_BACKEND': 'batch',
    'CAPSTONE_LEAF_ARP_ACCEPT': '1',
    'CAPSTONE_RING_ENABLE_PROBES': '1',
    'CAPSTONE_RING_PROBE_BACKEND': 'persistent',
    'CAPSTONE_RING_PROBE': '0.2',
    'CAPSTONE_RING_CPU_SAMPLE': '1.0',
    'CAPSTONE_RING_POST_MOVE_ACTION': 'none',
    'CAPSTONE_RING_FINAL_PING': '0',
    'CAPSTONE_RING_CAPTURE_ARP': '0',
    'CAPSTONE_RING_TCP_SAMPLE': '0',
    'CAPSTONE_RING_LEAF_INGRESS': '1',
    'CAPSTONE_RING_ROUTE_KEYS': '1',
    'CAPSTONE_RING_SPINE_EGRESS': '0',
    'CAPSTONE_RING_SAMPLE': '0.5',
    'CAPSTONE_RING_BASELINE': '3',
    'ENABLE_LIVE_ROUTE_GRAPH': 'false',
    'VISUALIZER_URL': 'http://127.0.0.1:5000',
    'ROUTE_SAMPLE_INTERVAL_SECONDS': '1.0',
}
DYNAMIC = ('CAPSTONE_ROBOT_COUNT', 'CAPSTONE_RING_ROBOTS', 'CAPSTONE_RING_WORKERS',
           'CAPSTONE_RING_LIVE_ORDER', 'CAPSTONE_RING_COMBINE_VERIFY',
           'CAPSTONE_RING_RECOVERY', 'CAPSTONE_RING_OUTPUT_DIR')
KEYS = set(PROFILE) | set(DYNAMIC)


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('robots', nargs='?', help='configured base robot count (multiple of 4)')
    p.add_argument('cycles', nargs='?', help='movement cycles (default 4)')
    p.add_argument('interval', nargs='?', help='start-to-start seconds (default 12)')
    p.add_argument('--workers', help='maximum movement workers (default moving robot count)')
    p.add_argument('--moving', help='moving subset (default all configured robots)')
    p.add_argument('--set', action='append', default=[], metavar='NAME=VALUE',
                   help='override a documented environment parameter; repeat as needed')
    p.add_argument('--dry-run', action='store_true', help='print resolved settings without starting pytest or writing files')
    return p


def resolve(args, environ, directory, stamp):
    cfg = dict(PROFILE)
    cfg.update({k: environ[k] for k in KEYS if k in environ})
    for item in args.set:
        k, sep, value = item.partition('=')
        if not sep or k not in KEYS:
            raise ValueError('Unknown or malformed --set: ' + item)
        cfg[k] = value
    for k, value in [('CAPSTONE_ROBOT_COUNT', args.robots), ('CAPSTONE_RING_CYCLES', args.cycles),
                     ('CAPSTONE_RING_T', args.interval), ('CAPSTONE_RING_WORKERS', args.workers),
                     ('CAPSTONE_RING_ROBOTS', args.moving)]:
        if value is not None:
            cfg[k] = value

    def integer(k, minimum=1, multiple=1):
        try:
            n = int(cfg[k])
        except (KeyError, ValueError):
            raise ValueError(k + ' must be supplied as an integer') from None
        if n < minimum or n % multiple:
            raise ValueError(f'{k} must be >= {minimum} and a multiple of {multiple}')
        cfg[k] = str(n)
        return n

    def number(k, positive=False):
        try:
            n = float(cfg[k])
        except (KeyError, ValueError):
            raise ValueError(k + ' must be numeric') from None
        if not math.isfinite(n) or n < 0 or (positive and n == 0):
            raise ValueError(k + (' must be finite and > 0' if positive else ' must be finite and >= 0'))
        cfg[k] = str(n)
        return n

    def choice(k, values):
        if cfg[k] not in values:
            raise ValueError(k + ' must be one of: ' + ', '.join(values))

    base = integer('CAPSTONE_ROBOT_COUNT', 4, 4)
    extra = integer('CAPSTONE_EXTRA_PER_LEAF', 0)
    total = base + 4 * extra
    cfg.setdefault('CAPSTONE_RING_ROBOTS', str(total))
    moving = integer('CAPSTONE_RING_ROBOTS', 4, 4)
    if moving > total:
        raise ValueError('Moving robot count exceeds configured population')
    cycles = integer('CAPSTONE_RING_CYCLES')
    cfg.setdefault('CAPSTONE_RING_WORKERS', str(moving))
    workers = integer('CAPSTONE_RING_WORKERS')
    interval = number('CAPSTONE_RING_T', True)
    cfg.setdefault('CAPSTONE_RING_RECOVERY', str(max(5.0, interval)))
    for k in ('CAPSTONE_RING_BASELINE', 'CAPSTONE_RING_RECOVERY', 'CAPSTONE_RING_CPU_SAMPLE', 'CAPSTONE_RING_TCP_SAMPLE'):
        number(k)
    for k in ('CAPSTONE_RING_PROBE', 'CAPSTONE_RING_SAMPLE', 'ROUTE_SAMPLE_INTERVAL_SECONDS'):
        number(k, True)
    choice('CAPSTONE_RING_MOVE_MODE', ('live', 'down_up'))
    choice('CAPSTONE_RING_EXEC_BACKEND', ('batch', 'legacy'))
    compatible = cfg['CAPSTONE_RING_MOVE_MODE'] == 'live' and cfg['CAPSTONE_RING_EXEC_BACKEND'] == 'batch'
    cfg.setdefault('CAPSTONE_RING_LIVE_ORDER', 'ip_first_combined' if compatible else 'ip_first')
    choice('CAPSTONE_RING_LIVE_ORDER', ('ip_first_combined', 'ip_first', 'mac_first'))
    if cfg['CAPSTONE_RING_MOVE_MODE'] == 'live' and cfg['CAPSTONE_RING_LIVE_ORDER'] == 'ip_first_combined' and not compatible:
        raise ValueError('Live ip_first_combined requires the batch execution backend')
    compatible = compatible and cfg['CAPSTONE_RING_LIVE_ORDER'] == 'ip_first_combined'
    cfg.setdefault('CAPSTONE_RING_COMBINE_VERIFY', '1' if compatible else '0')
    choice('CAPSTONE_RING_COMBINE_VERIFY', ('0', '1'))
    if cfg['CAPSTONE_RING_COMBINE_VERIFY'] == '1' and not compatible:
        raise ValueError('Combined verification requires live ip_first_combined with batch backend')
    choice('CAPSTONE_RING_POST_MOVE_ACTION', ('none', 'garp', 'gateway_arp', 'gateway_ping'))
    choice('CAPSTONE_RING_PROBE_BACKEND', ('persistent', 'subprocess'))
    for k in ('CAPSTONE_RING_ENABLE_PROBES', 'CAPSTONE_RING_FINAL_PING', 'CAPSTONE_RING_CAPTURE_ARP',
              'CAPSTONE_RING_LEAF_INGRESS', 'CAPSTONE_RING_ROUTE_KEYS', 'CAPSTONE_RING_SPINE_EGRESS'):
        choice(k, ('0', '1'))
    choice('CAPSTONE_LEAF_ARP_ACCEPT', ('1',))  # required by current ring test
    choice('ENABLE_LIVE_ROUTE_GRAPH', ('true', 'false'))
    if not cfg.get('CAPSTONE_RING_OUTPUT_DIR'):
        cfg['CAPSTONE_RING_OUTPUT_DIR'] = str(directory / 'mobility_results' /
            f'ring_{moving}robots_{cycles}cycles_T{str(interval).replace(".", "p")}_{stamp}')
    else:
        path = Path(cfg['CAPSTONE_RING_OUTPUT_DIR']).expanduser()
        cfg['CAPSTONE_RING_OUTPUT_DIR'] = str((directory / path).resolve())
    return cfg, {'configured_robots': total, 'moving_robots': moving, 'effective_workers': min(workers, moving)}


def check_installed(directory):
    # Guard against accidentally using the old, non-scalable source snapshot.
    requirements = {
        'test_evpn_capstone.py': ('CAPSTONE_ROBOT_COUNT', 'CAPSTONE_RING_ROBOTS', 'CAPSTONE_RING_ENABLE_PROBES', 'CAPSTONE_RING_ROUTE_KEYS'),
        'ring_mobility.py': ('CAPSTONE_RING_COMBINE_VERIFY', 'CAPSTONE_RING_WORKERS', 'ip_first_combined'),
        'ring_observation.py': ('CAPSTONE_RING_PROBE_BACKEND', 'CAPSTONE_RING_CPU_SAMPLE'),
        'probe_worker.py': ('PersistentIcmp',),
        'cpu_monitor.py': ('CpuMonitor',),
    }
    for name, markers in requirements.items():
        path = directory / name
        if not path.is_file() or not all(m in path.read_text() for m in markers):
            raise ValueError(f'{name} missing or older than the required scalable persistent-probe/combined-verify version. Keep your latest working files installed.')


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    directory = Path(__file__).resolve().parent
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    try:
        cfg, derived = resolve(args, os.environ, directory, stamp)
        cmd = [sys.executable, '-m', 'pytest', '-s', '-v', 'test_evpn_capstone.py', '-k', 'test_clockwise_ring_mobility']
        print('Ring configuration (profile + overrides):', flush=True)
        for key, value in sorted(cfg.items()):
            print(f'  {key}={value}', flush=True)
        print('Derived:', json.dumps(derived), flush=True)
        print('Command:', shlex.join(cmd), flush=True)
        if args.dry_run:
            return 0
        check_installed(directory)
        output = Path(cfg['CAPSTONE_RING_OUTPUT_DIR'])
        # Do not accidentally mix results from multiple experiments.
        if output.exists() and (not output.is_dir() or any(output.iterdir())):
            raise ValueError(f'Output path already contains results: {output}. Choose a fresh directory.')
        output.mkdir(parents=True, exist_ok=True)
        (output / 'ring_launch_config.json').write_text(json.dumps({
            'profile': 'ring_scalability_v2', 'environment': cfg, 'derived': derived,
            'command': cmd, 'utc_start': stamp}, indent=2) + '\n')
    except (ValueError, OSError) as exc:
        p.error(str(exc))
    env = os.environ.copy()
    env.update(cfg)
    return subprocess.run(cmd, cwd=directory, env=env).returncode


if __name__ == '__main__':
    sys.exit(main())
