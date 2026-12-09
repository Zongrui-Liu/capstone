"""Read-only offline deadline audit. No FRR or tshark needed for decoded runs."""
import csv
import json
from pathlib import Path
import statistics
import sys
from collections import defaultdict


def read(p):
    with p.open(newline='') as f: return list(csv.DictReader(f))


def write(p, rows):
    if not rows: return
    with p.open('w', newline='') as f:
        w=csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)


def audit(folder):
    folder=Path(folder)
    meta=json.loads((folder/'ring_metadata.json').read_text())
    cycles=read(folder/'cycle_events.csv')
    positions=read(folder/'identity_positions.csv')
    events=read(folder/'ring_bgp_type2_events.csv')
    timing=folder/'host_movement_timing.csv'
    hosts={(int(r['cycle']),r['identity_ip'],r['identity_mac'].lower(),r['leaf']):r for r in read(timing)} if timing.exists() else {}
    ads=defaultdict(list)
    for e in events:
        if e.get('direction')!='inbound' and e['event_type']=='advertisement' and e['ip_binding']=='mac_ip' and e['origin_class']=='local_origin' and e['source_router']==e['rd_owner_leaf']:
            ads[(e['ip'],e['mac'].lower(),e['source_router'])].append(float(e['timestamp_epoch']))
    for v in ads.values(): v.sort()
    summaries=[]; details=[]; pending=[]
    end=float(meta['end_epoch']); T=float(meta['requested_T_seconds'])
    for i,c in enumerate(cycles):
        k=int(c['cycle']); start=float(c['start_epoch']); nxt=float(cycles[i+1]['start_epoch']) if i+1<len(cycles) else end
        # No credit for advertisements after the next movement. Last cycle has a hypothetical T deadline.
        deadline=min(start+T,nxt,end)
        expected=[r for r in positions if int(r['cycle'])==k]
        current=[]
        for r in expected:
            key=(r['identity_ip'],r['identity_mac'].lower(),r['leaf'])
            h=hosts.get((k,*key),{}); launch=h.get('link_up_command_start_epoch') or h.get('mac_change_start_epoch') or h.get('combined_program_start_epoch'); ready=h.get('local_ready_epoch'); up=h.get('link_up_command_end_epoch') or h.get('mac_change_end_epoch') or h.get('combined_program_end_epoch') or h.get('combined_program_verify_end_epoch')
            # In MAC-first live mode, the MAC change alone does not complete
            # local IPv4 configuration. Use the later programming ACK for the
            # pending-after-configuration curve, not for the first-ad filter.
            mac_end=h.get('mac_change_end_epoch')
            if meta.get('live_order')=='mac_first' and mac_end:
                ip_end=h.get('ip_route_end_epoch')
                up=max(float(mac_end),float(ip_end)) if ip_end else ''
            lo=max(start,float(launch)) if launch else start
            first=next((t for t in ads[key] if lo<=t<nxt),None)
            d=dict(cycle=k,robot_ip=key[0],mac=key[1],expected_leaf=key[2],
                   first_local_ad_epoch=first if first is not None else '',
                   ad_from_cycle_start_seconds=first-start if first is not None else '',
                   advertised_by_T=int(first is not None and first<deadline),
                   advertised_before_next_or_end=int(first is not None),
                   link_up_command_end_epoch=h.get('link_up_command_end_epoch') or '',
                   mac_change_end_epoch=mac_end or '',
                   ip_route_end_epoch=h.get('ip_route_end_epoch') or '',
                   combined_program_start_epoch=h.get('combined_program_start_epoch') or '',
                   combined_program_end_epoch=h.get('combined_program_end_epoch') or '',
                   combined_program_verify_end_epoch=h.get('combined_program_verify_end_epoch') or '',
                   attachment_command_end_epoch=up or '',
                   local_ready_epoch=ready or '',
                   local_ready_by_T=int(float(ready)<deadline) if ready else '',
                   ad_minus_link_up_command_end_seconds=first-float(up) if first is not None and h.get('link_up_command_end_epoch') else '',
                   ad_minus_mac_change_end_seconds=first-float(mac_end) if first is not None and mac_end else '',
                   ad_minus_combined_program_verify_end_seconds=first-float(h['combined_program_verify_end_epoch']) if first is not None and h.get('combined_program_verify_end_epoch') else '',
                   ad_minus_combined_program_end_seconds=first-float(h['combined_program_end_epoch']) if first is not None and h.get('combined_program_end_epoch') else '')
            current.append(d)
        # Current cycle only: each identity contributes once, on its first
        # matching local-origin MAC/IP advertisement. Missing link-up timestamps
        # are unknown, not evidence of zero pending reconnected identities.
        # Stop at next actual cycle or observation end; do not carry old targets
        # into a new movement. An ad during link-up is already complete on return.
        up_known = sum(bool(r['attachment_command_end_epoch']) for r in current)
        changes = defaultdict(lambda: [0, 0])  # ads, link-up-without-ad delta
        for r in current:
            ad = r['first_local_ad_epoch']
            up = r['attachment_command_end_epoch']
            if ad != '':
                changes[float(ad)][0] += 1
            if up and start <= float(up) < nxt and (ad == '' or float(up) < float(ad)):
                changes[float(up)][1] += 1
                if ad != '':
                    changes[float(ad)][1] -= 1
        changes[start]; changes[deadline]; changes[nxt]
        advertised = ready_pending = 0
        for ts, (new_ads, delta) in sorted(changes.items()):
            advertised += new_ads
            ready_pending += delta
            pending.append(dict(cycle=k,timestamp_epoch=ts,
                elapsed_from_cycle_start_seconds=ts-start,
                expected_identities=len(current),
                advertised_identities=advertised,
                expected_not_yet_advertised=len(current)-advertised,
                reconnected_not_yet_advertised=ready_pending if up_known==len(current) and current else '',
                link_up_timing_known=up_known,
                expected_not_advertised_strictly_before_deadline=sum(not r["advertised_by_T"] for r in current) if ts==deadline else "",
                is_deadline=int(ts==deadline),is_window_end=int(ts==nxt)))
        details.extend(current)
        duration=float(c['apply_seconds']) if c.get('apply_seconds') else None
        ready_known=sum(r['local_ready_by_T']!='' for r in current)
        summaries.append(dict(cycle=k,expected_identities=len(current),requested_T_seconds=T,
            achieved_T_seconds=c['actual_T_seconds'],schedule_lag_seconds=c['schedule_lag_seconds'],
            batch_seconds=duration if duration is not None else '',batch_exceeded_T=int(duration>T) if duration is not None else '',
            deadline_window_seconds=deadline-start,window_to_next_or_end_seconds=nxt-start,
            deadline_observed_full_T=int(nxt>=start+T and end>=start+T),
            local_advertised_by_T=sum(r['advertised_by_T'] for r in current),
            local_advertised_before_next_or_end=sum(r['advertised_before_next_or_end'] for r in current),
            local_ready_known=ready_known,local_ready_by_T=sum(r['local_ready_by_T']==1 for r in current) if ready_known else '',
            ready_but_no_ad_by_T=sum(r['local_ready_by_T']==1 and not r['advertised_by_T'] for r in current) if ready_known else '',
            max_observed_ad_seconds=max((r['ad_from_cycle_start_seconds'] for r in current if r['ad_from_cycle_start_seconds']!=''),default=''),
            failed_or_incomplete_cycle=int(c['success']!='1' or len(current)!=int(c['robot_count']))))
    write(folder/'stress_deadline_summary.csv',summaries); write(folder/'stress_identity_deadlines.csv',details)
    write(folder/'stress_outstanding_advertisements.csv',pending)
    samples=read(folder/'fabric_samples.csv')
    starts=[float(s['timestamp_epoch']) for s in samples]
    gaps=[b-a for a,b in zip(starts,starts[1:])]
    durations=[float(s['sample_duration_seconds']) for s in samples if s.get('sample_duration_seconds')]
    queue_path=folder/'tcp_queue_samples.csv'
    queue_samples=read(queue_path) if queue_path.exists() else [s for s in samples if 'bgp_tcp_established_sockets' in s]
    per_leaf={}
    for leaf in ('leaf1','leaf2','leaf3','leaf4','leaf5'):
        key=leaf+'_type2_prefix_count'
        ts=sorted(float(s.get(key+'_end_epoch') or s['timestamp_epoch']) for s in samples if s.get(key) not in ('',None))
        intervals=[b-a for a,b in zip(ts,ts[1:])]
        per_leaf[leaf]=dict(observations=len(ts),median_gap_seconds=statistics.median(intervals) if intervals else None,max_gap_seconds=max(intervals,default=None))
    info=dict(per_leaf=per_leaf,queue_sample_count=len(queue_samples),sample_count=len(samples),max_sample_start_gap_seconds=max(gaps,default=None),
              median_sample_start_gap_seconds=statistics.median(gaps) if gaps else None,
              max_sample_duration_seconds=max(durations,default=None),
              timing_quality='per-query bounds available' if durations else 'legacy: sweep start only, individual observation times unknown',
              queue_zero_socket_samples=sum(s.get('bgp_tcp_established_sockets')=='0' for s in queue_samples),
              note='Local-origin NLRI observation is not proof of remote route installation. T deadline is relative to actual cycle start, capped at next start/end; final cycle hypothetical.')
    (folder/'stress_sampling_summary.json').write_text(json.dumps(info,indent=2))
    print(json.dumps(info,indent=2))
    for r in summaries: print('cycle',r['cycle'],'local MAC/IP by T',r['local_advertised_by_T'],'/',r['expected_identities'])
    return summaries

if __name__=='__main__':
    if len(sys.argv)!=2: raise SystemExit('Usage: python3 audit_stress.py <ring-folder>')
    audit(sys.argv[1])
