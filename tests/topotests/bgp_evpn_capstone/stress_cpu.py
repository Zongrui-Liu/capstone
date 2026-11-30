"""Read Linux /proc counters without launching monitoring subprocesses.

System counters are for the kernel visible to this container (typically the
Ubuntu VM); process counters cover visible PIDs named zebra or bgpd.
"""
import csv
import os
from pathlib import Path
import time


def system_ticks(root=Path('/proc')):
    fields = (root / 'stat').read_text().splitlines()[0].split()
    return tuple(map(int, fields[1:9]))  # exclude guest counters (already in user/nice)


def process_ticks(root=Path('/proc')):
    result = {}
    for p in root.iterdir():
        if not p.name.isdigit():
            continue
        try:
            raw = (p / 'stat').read_text()
            left, right = raw.index('('), raw.rindex(')')
            name = raw[left+1:right]
            if name not in ('zebra', 'bgpd'):
                continue
            v = raw[right+2:].split()  # v[0] is field 3
            result[(int(p.name), int(v[19]), name)] = int(v[11]) + int(v[12])
        except (OSError, ValueError, IndexError):
            continue  # process may have exited
    return result


def cpu_loop(folder, start_epoch, stop, interval, errors, root=Path('/proc')):
    hz = os.sysconf('SC_CLK_TCK')
    fields = ['start_epoch','end_epoch','elapsed_seconds','interval_seconds',
              'system_busy_pct','system_iowait_pct','system_steal_pct',
              'bgpd_cpu_pct_one_core','zebra_cpu_pct_one_core',
              'bgpd_visible_pids','zebra_visible_pids','bgpd_matched_pids','zebra_matched_pids']
    with (folder / 'cpu_samples.csv').open('w', newline='', buffering=1) as f, \
         (folder / 'daemon_cpu_samples.csv').open('w', newline='', buffering=1) as g:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader()
        pfields = ['start_epoch','end_epoch','pid','pid_start_ticks','daemon','cpu_pct_one_core']
        pw = csv.DictWriter(g, fieldnames=pfields); pw.writeheader()
        prev = None
        while not stop.is_set():
            try:
                t = time.time(); mono = time.monotonic()
                ticks = system_ticks(root); procs = process_ticks(root)
                if prev is not None:
                    pt, pm, old, before = prev
                    elapsed = mono - pm
                    d = [b-a for a,b in zip(old,ticks)]; total = sum(d)
                    row = dict(start_epoch=pt, end_epoch=t, elapsed_seconds=t-start_epoch,
                               interval_seconds=elapsed)
                    if total > 0 and min(d)>=0:
                        row.update(system_busy_pct=100*(total-d[3]-d[4]-d[7])/total,
                                   system_iowait_pct=100*d[4]/total, system_steal_pct=100*d[7]/total)
                    for name in ('bgpd','zebra'):
                        keys = [k for k in procs if k[2]==name]
                        matched = [k for k in keys if k in before and procs[k]>=before[k]]
                        row[name+'_visible_pids'] = len(keys)
                        row[name+'_matched_pids'] = len(matched)
                        vals = []
                        for k in matched:
                            pct = 100*(procs[k]-before[k])/(hz*elapsed)
                            vals.append(pct)
                            pw.writerow(dict(start_epoch=pt,end_epoch=t,pid=k[0],pid_start_ticks=k[1],daemon=name,cpu_pct_one_core=pct))
                        row[name+'_cpu_pct_one_core'] = sum(vals) if vals else ''
                    w.writerow(row)
                prev = (t,mono,ticks,procs)
            except Exception as exc:
                if len(errors)<20: errors.append('CPU: '+repr(exc))
                prev = None
            stop.wait(interval)
