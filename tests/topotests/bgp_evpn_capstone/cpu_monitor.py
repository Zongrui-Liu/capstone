"""Low-overhead optional /proc CPU monitoring, no per-sample subprocesses."""
import csv
import json
import os
from pathlib import Path
import threading
import time


def cpu_ticks():
    result = {}
    with open('/proc/stat') as f:
        for line in f:
            p = line.split()
            if not p or not (p[0] == 'cpu' or p[0].startswith('cpu') and p[0][3:].isdigit()):
                continue
            # guest and guest_nice already included in user/nice.
            values = [int(x) for x in p[1:9]]
            values += [0] * (8-len(values))
            result[p[0]] = values
    return result


def usage(a, b):
    d = [y-x for x,y in zip(a,b)]
    total = sum(d)
    if total <= 0 or min(d) < 0:
        return None
    # Busy excludes idle, iowait and steal (unavailable CPU time).
    return (100*(total-d[3]-d[4]-d[7])/total, 100*d[4]/total, 100*d[7]/total)


def proc_ticks(pid):
    try:
        raw = Path('/proc', str(pid), 'stat').read_text()
        end = raw.rindex(')')
        name = raw[raw.index('(')+1:end]
        p = raw[end+2:].split()  # index 0 = field 3
        return name, int(p[19]), int(p[11])+int(p[12]), int(p[13])+int(p[14])
    except (OSError, ValueError, IndexError):
        return None


def find_processes(folder):
    result = {}
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        data = proc_ticks(pid)
        if not data:
            continue
        if data[0] in ('bgpd','zebra'):
            result[pid] = data[0]
        elif data[0].startswith('python'):
            try:
                args = (entry/'cmdline').read_bytes().split(b'\0')
                if any(x.endswith(b'/probe_worker.py') or x == b'probe_worker.py' for x in args) and any(str(folder.resolve()).encode() in x for x in args):
                    result[pid] = 'probe_worker'
            except OSError:
                pass
    result[os.getpid()] = 'pytest'
    return result


class CpuMonitor:
    def __init__(self, folder, interval):
        self.folder = Path(folder)
        self.interval = interval
        self.stop_event = threading.Event()
        self.thread = None
        self.error = None
        self.count = 0

    def start(self):
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(5)
            if self.thread.is_alive():
                self.error = 'CPU sampler did not stop within 5s'

    def _run(self):
        try:
            self._sample()
        except Exception as exc:
            self.error = repr(exc)

    def _sample(self):
        tracked = find_processes(self.folder)
        hz = os.sysconf('SC_CLK_TCK')
        meta = {'interval_seconds': self.interval, 'logical_cpus_visible': len(cpu_ticks())-1,
                'affinity_cpus': sorted(os.sched_getaffinity(0)), 'clock_ticks_per_second': hz,
                'tracked_pids': tracked, 'scope': '/proc/stat system/VM-wide, not container-only; daemon processes visible in PID namespace at start; probe CPU includes reaped child CPU'}
        for path in ('/sys/fs/cgroup/cpu.max', '/sys/fs/cgroup/cpuset.cpus.effective', '/proc/self/cgroup'):
            try: meta[path] = Path(path).read_text().strip()
            except OSError: pass
        (self.folder/'cpu_monitor_metadata.json').write_text(json.dumps(meta, indent=2))
        fields = ['start_epoch','end_epoch','interval_seconds','system_busy_pct','system_iowait_pct','system_steal_pct','max_core_busy_pct']
        for group in ('bgpd','zebra','probe_worker','pytest'):
            fields += [group+'_cpu_pct_one_core',group+'_matched_pids',group+'_tracked_pids']
        with (self.folder/'cpu_samples.csv').open('w',newline='',buffering=1) as f, (self.folder/'cpu_core_samples.csv').open('w',newline='',buffering=1) as cf, (self.folder/'daemon_cpu_samples.csv').open('w',newline='',buffering=1) as pf:
            w = csv.DictWriter(f,fieldnames=fields); w.writeheader()
            cw = csv.writer(cf); cw.writerow(['start_epoch','end_epoch','cpu','busy_pct','iowait_pct','steal_pct'])
            pw = csv.writer(pf); pw.writerow(['start_epoch','end_epoch','pid','pid_start_ticks','daemon','cpu_pct_one_core'])
            t0,m0 = time.time(),time.monotonic()
            a = cpu_ticks(); pa = {pid:proc_ticks(pid) for pid in tracked}
            while not self.stop_event.wait(self.interval):
                t1,m1 = time.time(),time.monotonic(); b=cpu_ticks(); pb={pid:proc_ticks(pid) for pid in tracked}
                dt=m1-m0; vals=usage(a['cpu'],b['cpu']); cores=[]
                for key in sorted(set(a)&set(b)):
                    if key=='cpu': continue
                    v=usage(a[key],b[key])
                    if v is not None:
                        cores.append(v[0]); cw.writerow([t0,t1,key,*v])
                row=dict(start_epoch=t0,end_epoch=t1,interval_seconds=dt,max_core_busy_pct=max(cores) if cores else '')
                if vals is not None:
                    row.update(zip(('system_busy_pct','system_iowait_pct','system_steal_pct'),vals))
                for group in ('bgpd','zebra','probe_worker','pytest'):
                    pids=[p for p,g in tracked.items() if g==group]; scores=[]
                    for pid in pids:
                        x,y=pa.get(pid),pb.get(pid)
                        if not x or not y or x[:2]!=y[:2]: continue
                        ticks=y[2]-x[2]+(y[3]-x[3] if group=='probe_worker' else 0)
                        if ticks<0: continue
                        pct=100*ticks/hz/dt; scores.append(pct)
                        pw.writerow([t0,t1,pid,y[1],group,pct])
                    row[group+'_cpu_pct_one_core']=sum(scores) if scores and len(scores)==len(pids) else ''
                    row[group+'_matched_pids']=len(scores); row[group+'_tracked_pids']=len(pids)
                w.writerow(row); self.count+=1
                t0,m0,a,pa=t1,m1,b,pb
