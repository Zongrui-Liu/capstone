"""Summarize CPU/probe/signalling experiments using the same interval per run."""
import argparse
import csv
import json
from pathlib import Path
from statistics import mean


def rows(path):
    if not path.exists():
        return []
    with path.open(newline='') as f:
        return list(csv.DictReader(f))


def load(path):
    return json.loads(path.read_text()) if path.exists() else {}


def num(row, key):
    try:
        return float(row[key])
    except (KeyError, ValueError, TypeError):
        return None


def summarize(folder):
    folder = Path(folder)
    cpu = rows(folder/'cpu_samples.csv')
    cycles = rows(folder/'cycle_events.csv')
    endpoints = rows(folder/'endpoint_deadlines.csv')
    manifest = load(folder/'capture_manifest.json')
    status = load(folder/'observation_status.json')
    meta = load(folder/'cpu_monitor_metadata.json')
    movement_meta = load(folder/'ring_metadata.json')
    hosts = rows(folder/'host_movement_timing.csv')
    if not cpu or not cycles:
        raise ValueError(f'{folder}: CPU or cycle samples missing')
    # Compare from first actual movement to end of last movement's full
    # scheduled deadline window. Exclude setup and final recovery.
    starts = [float(r['start_epoch']) for r in cycles]
    ends = [float(r['end_epoch']) for r in cycles]
    lo = min(starts)
    hi = max(max(ends), max(float(r['start_epoch'])+float(r['requested_T_seconds']) for r in cycles))
    cpu_lo = float(cpu[0]['start_epoch'])
    cpu_hi = float(cpu[-1]['end_epoch'])
    lo, hi = max(lo, cpu_lo), min(hi, cpu_hi)
    if hi <= lo:
        raise ValueError(f'{folder}: no CPU samples during movement experiment')
    def stats(key):
        pairs = []
        for r in cpu:
            overlap = max(0, min(hi,float(r['end_epoch']))-max(lo,float(r['start_epoch'])))
            v = num(r,key)
            if overlap and v is not None:
                pairs.append((v,overlap))
        if not pairs:
            return None
        return {'mean':sum(v*w for v,w in pairs)/sum(w for v,w in pairs),
                'peak_sample':max(v for v,w in pairs),'covered_seconds':sum(w for v,w in pairs)}
    attempts=success=0
    for file in folder.glob('controller_probe_*.csv'):
        for r in rows(file):
            # Completed attempts entirely inside CPU comparison window.
            if lo <= float(r['probe_start_epoch']) and float(r['probe_end_epoch']) <= hi:
                attempts+=1; success+=int(r['success'])
    def avg(key, records):
        vals=[v for r in records if (v:=num(r,key)) is not None]
        return {'mean':mean(vals),'max':max(vals),'observations':len(vals)} if vals else None
    # Reconstruct launch/return skew for older archives as well. A batch
    # containing verification exposes only an upper bound on programming time.
    per_cycle = []
    for c in cycles:
        group = [h for h in hosts if h.get('cycle') == c['cycle']]
        if c.get('success') != '1' or len(group) != int(c['robot_count']):
            continue
        begins = [num(h,'combined_program_start_epoch') for h in group]
        finishes = [num(h,'combined_program_verify_end_epoch' if movement_meta.get('combine_verify') else 'combined_program_end_epoch') for h in group]
        ready = [num(h,'local_ready_epoch') for h in group]
        if not group or any(v is None for v in begins+finishes+ready):
            continue
        per_cycle.append({'launch_skew_seconds':max(begins)-min(begins),
                          'batch_return_skew_seconds':max(finishes)-min(finishes),
                          'batch_span_seconds':max(finishes)-min(begins),
                          'last_batch_return_from_cycle_start_seconds':max(finishes)-float(c['start_epoch']),
                          'local_ready_skew_seconds':max(ready)-min(ready)})
    sys_cpu = stats('system_busy_pct')
    # Number of visible logical CPUs, from the per-core samples, not physical cores.
    cores = len({r['cpu'] for r in rows(folder/'cpu_core_samples.csv') if r.get('cpu')})
    return {'folder':str(folder),'backend':manifest.get('probe_backend','unrecorded'),
            'movement_workers':movement_meta.get('movement_workers'),
            'combine_verify':bool(movement_meta.get('combine_verify',False)),
            'visible_logical_cpus':cores or None,
            'mean_busy_logical_cores':sys_cpu['mean']*cores/100 if sys_cpu and cores else None,
            'batch_timing_note':'Batch return includes verification; exact programming completion unavailable' if movement_meta.get('combine_verify') else 'Batch return excludes separate verification; exact MAC-change time unavailable',
            'combined_batch_timing':{k:avg(k,per_cycle) for k in ('launch_skew_seconds','batch_return_skew_seconds','batch_span_seconds','last_batch_return_from_cycle_start_seconds','local_ready_skew_seconds')},
            'window_seconds':hi-lo,'cpu_samples':len(cpu),'cpu_error':status.get('cpu_error'),
            'tracked_pid_counts':{g:sum(v==g for v in meta.get('tracked_pids',{}).values()) for g in ('bgpd','zebra','probe_worker','pytest')},
            'cpu':{k:stats(k) for k in ('system_busy_pct','system_iowait_pct','system_steal_pct','max_core_busy_pct','bgpd_cpu_pct_one_core','zebra_cpu_pct_one_core','probe_worker_cpu_pct_one_core','pytest_cpu_pct_one_core')},
            'probe_attempts':attempts,'probe_attempts_per_second':attempts/(hi-lo),'probe_success_pct':100*success/attempts if attempts else None,
            'movement_seconds':avg('apply_seconds',cycles),'identity_flush_seconds':avg('live_flush_phase_seconds',cycles),
            'identity_program_seconds':avg('live_combined_program_phase_seconds',cycles),
            'separate_verify_seconds':avg('live_combined_verify_phase_seconds',cycles),
            'integrated_program_verify_seconds':avg('live_combined_program_verify_phase_seconds',cycles),
            'signalling_completion_seconds':avg('last_expected_remote_ad_and_withdrawal_seconds',endpoints),
            'rib_observed_seconds':avg('rib_all_correct_observed_seconds',endpoints),
            'receipt_deadline_status':{s:sum(r.get('receipt_deadline_status')==s for r in endpoints) for s in sorted({r['receipt_deadline_status'] for r in endpoints})},
            'rib_status':{s:sum(r.get('rib_observation_status')==s for r in endpoints) for s in sorted({r['rib_observation_status'] for r in endpoints})}}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folders',nargs='+')
    args=parser.parse_args()
    for folder in args.folders:
        report=summarize(folder)
        target=Path(folder)/'probe_cpu_summary.json'
        target.write_text(json.dumps(report,indent=2)+'\n')
        print(json.dumps(report,indent=2))
