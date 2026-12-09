"""Offline endpoint receipt and sampled global EVPN Type-2 RIB audit.

Receipt is wire evidence, not acceptance/installation. RIB check is a strict
prefix-content criterion (correct IP/MAC and RD, no stale/extra moving MAC
prefixes); it does not claim a Zebra/kernel FIB or data-plane measurement.
"""
import csv
import json
import re
from pathlib import Path
from collections import defaultdict
from bisect import bisect_left

LEAVES = tuple('leaf'+str(i) for i in range(1,6))
ROBOT_LEAVES = LEAVES[:4]
RD = re.compile(r'^(10\.0\.0\.[1-5]):\d+$')
MAC = re.compile(r'(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}')
IP = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')


def compact_route_keys(response):
    """Extract exact prefix keys from the existing per-RD FRR JSON response.

    Fail closed for unsupported schemas/count mismatches; raw key example
    [2]:[0]:[48]:[aa:bb:cc:dd:ee:ff]:[32]:[45.0.0.11].
    No per-route vtysh calls. Includes nonmoving MACs for count cross-check.
    """
    count = response.get('numPrefix')
    records = []
    for rd, table in response.items():
        # Standard IPv4 RD; do not silently infer owner from a next hop.
        match = RD.fullmatch(rd)
        if not match or not isinstance(table, dict):
            continue
        owner = 'leaf'+match.group(1).split('.')[-1]
        for prefix, value in table.items():
            if not prefix.startswith('[2]:'):
                continue
            mac = MAC.search(prefix)
            if not mac or not isinstance(value, dict):
                return dict(ok=False, reason='unrecognized Type-2 key/value', count=count, keys=[])
            ip = IP.search(prefix[mac.end():])
            if not ip and '[32]' in prefix[mac.end():]:
                return dict(ok=False, reason='unrecognized IPv4 binding', count=count, keys=[])
            records.append([owner, mac.group(0).lower(), ip.group(0) if ip else ''])
    if not isinstance(count,int) or count != len(records):
        return dict(ok=False, reason='RD/prefix schema or count mismatch', count=count, keys=[])
    return dict(ok=True, count=count, keys=records)


def read_csv(path):
    with path.open(newline='') as f: return list(csv.DictReader(f))


def write_csv(path, rows):
    if not rows: return
    with path.open('w', newline='') as f:
        w=csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)


def audit_endpoints(folder):
    folder=Path(folder)
    manifest=json.loads((folder/'capture_manifest.json').read_text())
    meta=json.loads((folder/'ring_metadata.json').read_text())
    cycles=read_csv(folder/'cycle_events.csv')
    pos=defaultdict(list)
    for r in read_csv(folder/'identity_positions.csv'): pos[int(r['cycle'])].append(r)
    active={r['identity_mac'].lower() for r in pos[0]}
    timing=folder/'host_movement_timing.csv'
    host={(int(r['cycle']),r['identity_mac'].lower(),r['leaf']):r for r in read_csv(timing)} if timing.exists() else {}
    # Require both ingress captures at each receiver. Missing scope is unknown,
    # never a zero-percent result. Sender & receiver are distinct metadata.
    scope={(c.get('receiver_router'),c.get('source_router')) for c in manifest['captures'] if c.get('direction')=='inbound'}
    ingress_enabled=all((l,s) in scope for l in LEAVES for s in ('spine1','spine2'))
    capture_health=True
    for c in manifest['captures']:
        if c.get('direction')!='inbound': continue
        log=folder/(c['file']+'.stderr')
        drops=re.search(r'(\d+) packets dropped by kernel',log.read_text(errors='replace')) if log.exists() else None
        if not drops or int(drops.group(1))!=0: capture_health=False
    events=defaultdict(list)
    for e in read_csv(folder/'ring_bgp_type2_events.csv'):
        mac=e['mac'].lower(); owner=e['rd_owner_leaf']
        if mac not in active or owner not in ROBOT_LEAVES: continue
        # Ignore spine egress duplicates; only receiver's real ingress counts.
        if e.get('direction')=='inbound':
            dest=e.get('receiver_router','')
            if dest not in LEAVES or dest==owner: continue
        elif e.get('direction')=='outbound' and e['source_router']==owner:
            dest=owner
        else: continue
        events[(dest,owner,mac,e['ip'],e['event_type'])].append(float(e['timestamp_epoch']))
    for ts in events.values(): ts.sort()
    def first(key,lo,hi):
        ts=events[key]; i=bisect_left(ts,lo)
        return ts[i] if i<len(ts) and ts[i]<hi else None
    snapshots=defaultdict(list)
    snapfile=folder/'evpn_route_keys.jsonl'
    if snapfile.exists():
        with snapfile.open() as f:
            for line in f:
                try: snap=json.loads(line)
                except json.JSONDecodeError: continue
                if snap.get('leaf') in LEAVES: snapshots[snap['leaf']].append(snap)
    # Verify the baseline for each leaf, so schema mismatches / nonimported
    # MAC-only routes cannot masquerade as valid convergence measurements.
    def expected(rows):
        return {(r['leaf'],r['identity_mac'].lower(),ip) for r in rows for ip in ('',r['identity_ip'])}
    def correct(snap, targets):
        if not snap.get('ok'): return None
        actual={tuple(k) for k in snap['keys'] if k[1] in active}
        return actual==targets
    start0=float(cycles[0]['start_epoch']) if cycles and cycles[0].get('start_epoch') else float('inf')
    baseline={l:any(correct(s,expected(pos[0])) is True for s in snapshots[l] if s['end_epoch']<=start0) for l in LEAVES}
    details=[]; summary=[]; rib=[]; T=float(meta['requested_T_seconds']); end=float(meta['end_epoch'])
    for i,c in enumerate(cycles):
        if not c.get('start_epoch'): continue
        k=int(c['cycle']); start=float(c['start_epoch']); nxt=float(cycles[i+1].get('start_epoch') or end) if i+1<len(cycles) else end
        limit=min(start+T,nxt,end); full=(nxt>=start+T and end>=start+T)
        target=expected(pos[k]); previous={r['identity_mac'].lower():r for r in pos[k-1]}
        complete_movement=c['success']=='1' and len(pos[k])==int(c['robot_count']) and len(previous)==len(pos[k])
        all_times=[]; all_wds=[]; window_ads=[]; window_wds=[]; identity_ok=0; leaf5_ok=0; receipts=0; wd_receipts=0; total_remote=0; total_wd=0
        for r in pos[k]:
            mac=r['identity_mac'].lower(); ip=r['identity_ip']; owner=r['leaf']; old=previous.get(mac,{}).get('leaf','')
            h=host.get((k,mac,owner),{}); launch=h.get('mac_change_start_epoch') or h.get('link_up_command_start_epoch') or h.get('combined_program_start_epoch')
            lo=max(start,float(launch)) if launch else start
            identity_times=[]; leaf5_times=[]
            for binding in ('',ip):
                # Old origin's explicit withdrawal and all remote receipts
                # are tracked separately; no mandatory withdrawal ordering.
                for receiver in LEAVES:
                    if receiver!=owner:
                        total_remote+=1
                        late=first((receiver,owner,mac,binding,'advertisement'),lo,nxt)
                        if late is not None: window_ads.append(late)
                        t=late if late is not None and late<limit else None
                        if t is not None: receipts+=1; all_times.append(t)
                        identity_times.append(t)
                        if receiver=='leaf5': leaf5_times.append(t)
                        if ingress_enabled:
                            details.append(dict(cycle=k,robot_ip=ip,mac=mac,binding='mac_ip' if binding else 'mac_only',expected_origin=owner,receiver=receiver,event='advertisement',first_epoch=t if t is not None else '',seconds_from_cycle_start=t-start if t is not None else '',observed_by_deadline=int(t is not None),first_in_cycle_window_epoch=late if late is not None else ''))
                    if old and receiver!=old:
                        total_wd+=1
                        late_w=first((receiver,old,mac,binding,'withdrawal'),start,nxt)
                        if late_w is not None: window_wds.append(late_w)
                        w=late_w if late_w is not None and late_w<limit else None
                        if w is not None: wd_receipts+=1; all_wds.append(w)
                        if ingress_enabled:
                            details.append(dict(cycle=k,robot_ip=ip,mac=mac,binding='mac_ip' if binding else 'mac_only',expected_origin=old,receiver=receiver,event='withdrawal',first_epoch=w if w is not None else '',seconds_from_cycle_start=w-start if w is not None else '',observed_by_deadline=int(w is not None),first_in_cycle_window_epoch=late_w if late_w is not None else ''))
            identity_ok+=int(len(identity_times)==8 and all(t is not None for t in identity_times))
            leaf5_ok+=int(len(leaf5_times)==2 and all(t is not None for t in leaf5_times))
        # Last complete pre-deadline sample on each leaf, not a simultaneous snapshot.
        correct_leaves=0; known_leaves=0; rib_times=[]
        for leaf in LEAVES:
            eligible=sorted((s for s in snapshots[leaf] if s['start_epoch']>=start and s['end_epoch']<limit),key=lambda s:s['end_epoch'])
            # Only snapshots after all local commands finished certify correct
            # target content (earlier samples can show a fleeting hybrid state).
            apply_end=float(c.get('end_epoch') or start)
            eligible=[s for s in eligible if s['start_epoch']>=apply_end]
            valid=bool(complete_movement and baseline[leaf] and eligible and eligible[-1].get('ok'))
            last=eligible[-1] if eligible else None
            state=correct(last,target) if valid else None
            if valid: known_leaves+=1
            # First sample of the final uninterrupted correct sampled suffix.
            first_correct=None
            if state is True:
                correct_leaves+=1
                for snap in reversed(eligible):
                    if correct(snap,target) is not True: break
                    first_correct=snap['end_epoch']
                rib_times.append(first_correct)
            rib.append(dict(cycle=k,leaf=leaf,baseline_schema_and_content_ok=int(baseline[leaf]),sample_start_epoch=last['start_epoch'] if last else '',sample_end_epoch=last['end_epoch'] if last else '',correct_type2_content=int(state) if state is not None else '',first_final_correct_sample_seconds=first_correct-start if first_correct is not None else '',note='Strict global BGP RIB prefix keys, not selected forwarding path'))
        assessable=bool(ingress_enabled and capture_health and complete_movement)
        # Only complete expected arrival sets have a last-completion timestamp.
        # An incomplete measurement is not assigned the last partial event.
        full_ad=bool(total_remote and receipts==total_remote)
        full_wd=bool(total_wd and wd_receipts==total_wd)
        window_full_ad=bool(total_remote and len(window_ads)==total_remote)
        window_full_wd=bool(total_wd and len(window_wds)==total_wd)
        summary.append(dict(cycle=k,expected_robots=len(pos[k]),requested_T_seconds=T,deadline_window_seconds=limit-start,full_deadline_observed=int(full),movement_complete=int(complete_movement),ingress_scope_complete=int(ingress_enabled),ingress_capture_no_reported_drops=int(capture_health) if ingress_enabled else '',
            expected_remote_advertisement_pairs=total_remote if ingress_enabled else '',remote_advertisement_pairs_by_T=receipts if ingress_enabled else '',robots_all_remote_advertisements_by_T=identity_ok if ingress_enabled else '',robots_leaf5_both_advertisements_by_T=leaf5_ok if ingress_enabled else '',
            last_expected_remote_advertisement_seconds=max(window_ads)-start if ingress_enabled and window_full_ad else '',expected_remote_withdrawal_pairs=total_wd if ingress_enabled else '',remote_withdrawal_pairs_by_T=wd_receipts if ingress_enabled else '',last_expected_remote_withdrawal_seconds=max(window_wds)-start if ingress_enabled and window_full_wd else '',
            last_expected_remote_ad_and_withdrawal_seconds=max(window_ads+window_wds)-start if ingress_enabled and window_full_ad and window_full_wd else '',
            receipt_deadline_status=('PASS' if full_ad else ('MISS' if full else 'UNKNOWN')) if assessable else 'UNKNOWN',
            explicit_withdrawal_deadline_status=('PASS' if full_wd else ('MISS' if full else 'UNKNOWN')) if assessable else 'UNKNOWN',
            rib_leaves_with_usable_sample=known_leaves,rib_leaves_correct_last_sample=correct_leaves,rib_all_correct_observed_seconds=max(rib_times)-start if known_leaves==correct_leaves==5 else '',
            rib_observation_status=('OBSERVED_ALL_CORRECT' if known_leaves==correct_leaves==5 else ('NOT_OBSERVED_ALL_CORRECT' if full else 'UNKNOWN')) if complete_movement and known_leaves==5 else 'UNKNOWN'))
    write_csv(folder/'endpoint_deadlines.csv',summary)
    write_csv(folder/'endpoint_identity_events.csv',details)
    write_csv(folder/'endpoint_rib_observations.csv',rib)
    print('Endpoint audit:', [(r['cycle'],r['receipt_deadline_status'],r['rib_observation_status']) for r in summary])
    return summary


if __name__=='__main__':
    import sys
    audit_endpoints(sys.argv[1])
