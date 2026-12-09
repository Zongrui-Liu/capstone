"""One dashboard figure for supervisor: actual signaling, route size, and MAC/IP advertisement deadlines.
Usage: python3 plot_ring.py mobility_results/ring_.../
"""
import argparse
import csv
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator


def read(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def num(row, key):
    val = row.get(key, "")
    return float(val) if val not in ("", None) else float("nan")


def plot(folder, prefix_style="hybrid"):
    folder = Path(folder)
    series = read(folder / "ring_timeseries.csv")
    if not series:
        raise ValueError("ring_timeseries.csv is empty")
    cycles = read(folder / "cycle_events.csv")
    meta = json.loads((folder / "capture_manifest.json").read_text())
    details = json.loads((folder / "ring_metadata.json").read_text())
    zero = float(meta["started_epoch"])
    x = [num(r, "time_seconds") for r in series]
    bin_width = x[1]-x[0] if len(x)>1 else 2*x[0]
    deadline_path = folder / "stress_deadline_summary.csv"
    outstanding_path = folder / "stress_outstanding_advertisements.csv"
    if not deadline_path.is_file() or not outstanding_path.is_file():
        from audit_stress import audit
        audit(folder)
    deadlines = read(deadline_path)

    # Reserve a dedicated final row for the explanatory note.  Previously,
    # fig.text(..., y=0.003) overlaid the bottom panel's x-axis label, even
    # with constrained_layout=True, because figure-level text was not laid out.
    fig = plt.figure(figsize=(12, 9), constrained_layout=True)
    grid = fig.add_gridspec(4, 1, height_ratios=(3, 3, 2.6, 1.05))
    axes = [fig.add_subplot(grid[0, 0])]
    axes.extend(fig.add_subplot(grid[i, 0], sharex=axes[0]) for i in (1, 2))
    note_ax = fig.add_subplot(grid[3, 0])
    note_ax.set_axis_off()
    plt.setp(axes[0].get_xticklabels(), visible=False)
    plt.setp(axes[1].get_xticklabels(), visible=False)
    axes[0].plot(x, [num(r, "robot_origin_leaf_outbound_advertisements" if "robot_origin_leaf_outbound_advertisements" in r else "robot_advertisements") for r in series],
                 marker=".", label="Robot leaf outbound Type-2 ads/bin")
    axes[0].plot(x, [num(r, "robot_origin_leaf_outbound_withdrawals" if "robot_origin_leaf_outbound_withdrawals" in r else "robot_withdrawals") for r in series],
                 marker=".", label="Robot leaf outbound Type-2 withdrawals/bin")
    ingress = bool(meta.get("capture_leaf_ingress"))
    if ingress:
        axes[0].plot(x,[num(r,"robot_ingress_advertisements") for r in series],color="C0",linestyle="--",alpha=.8,label="Leaf ingress ads/bin")
        axes[0].plot(x,[num(r,"robot_ingress_withdrawals") for r in series],color="C1",linestyle="--",alpha=.8,label="Leaf ingress withdrawals/bin")
    axes[0].set_ylabel("Type-2 NLRIs / {:g} s".format(bin_width))
    axes[0].legend(loc="upper right", fontsize=9)

    fabric = read(folder / "fabric_samples.csv")
    modern = bool(fabric and "sample_end_epoch" in fabric[0])
    # A long gap means more than two requested sampling intervals between
    # observations of the SAME series. It is a display convention, not a
    # convergence threshold. The legacy manifest may not contain the interval.
    requested_sample = float(meta.get("requested_sample_seconds", 0.5))
    if not math.isfinite(requested_sample) or requested_sample <= 0:
        requested_sample = 0.5
    gap_limit = 2 * requested_sample

    first_move = float(cycles[0]["start_epoch"]) if cycles else float("inf")

    def raw_route(key, label, **style):
        points = [(num(r,key+"_end_epoch") if modern else num(r,"timestamp_epoch"),num(r,key),
                   num(r,key+"_start_epoch")) for r in fabric]
        points = sorted((t-zero,v,begin-zero) for t,v,begin in points if math.isfinite(t) and math.isfinite(v))
        if not points: return
        line, = axes[1].plot([p[0] for p in points], [p[1] for p in points],
                             linestyle="None", marker="o", markersize=3.5,
                             label=label, zorder=4, **style)
        color = line.get_color()
        # Last observed pre-movement count, not theoretical table size.
        # Query must have completed before the first cycle.
        before = [v for t,v,begin in points if t+zero < first_move]
        if before:
            axes[1].axhline(before[-1],color=color,alpha=.22,linestyle=":",linewidth=1,zorder=1)
        if prefix_style == "hybrid":
            for left, right in zip(points, points[1:]):
                long_gap = right[0] - left[0] > gap_limit
                axes[1].plot([left[0], right[0]], [left[1], right[1]],
                             color=color, linestyle=(0,(5,3)) if long_gap else "-",
                             alpha=(.48 if long_gap else .88) * (style.get("alpha", 1)),
                             linewidth=1.45, zorder=2, label="_nolegend_")
        elif modern:
            bounds = [p for p in points if math.isfinite(p[2]) and p[2] <= p[0]]
            axes[1].hlines([p[1] for p in bounds],[p[2] for p in bounds],[p[0] for p in bounds],
                           color=color, alpha=.25, linewidth=1)
    for leaf in ("leaf1", "leaf2", "leaf3", "leaf4", "leaf5"):
        raw_route(leaf+"_type2_prefix_count", "Type-2 ({})".format(leaf))

    axes[1].set_ylabel("BGP EVPN prefixes")
    # Separate the meaning of the line styles from the router colors.
    axes[1].legend(loc="upper right", fontsize=8, ncol=2)
    if prefix_style == "hybrid":
        axes[1].set_title("Actual observations + visual guides (dashed: gap > {:g} s)".format(gap_limit),
                          fontsize=9, loc="left")
    endpoint_path=folder/"endpoint_deadlines.csv"
    endpoints={int(r["cycle"]):r for r in read(endpoint_path)} if endpoint_path.exists() else {}
    by_cycle = {int(c["cycle"]): c for c in cycles}
    for d in deadlines:
        k = int(d["cycle"])
        start = float(by_cycle[k]["start_epoch"])-zero
        window = float(d["deadline_window_seconds"])
        deadline = start+window
        n = int(d["expected_identities"])
        observed = int(d["local_advertised_by_T"])
        if not n: continue
        fraction = 100*observed/n
        truncated = d.get("deadline_observed_full_T") != "1"
        # Bars are placed at the actual evaluated deadline, not at cycle start.
        width=min(.55, max(.08,window*.18))
        e=endpoints.get(k,{})
        endpoint_count=e.get("robots_all_remote_advertisements_by_T", "")
        center=deadline-width/2 if endpoint_count!="" else deadline
        axes[2].bar(center, fraction, width=width,
                    color="C0", alpha=.8, hatch="//" if truncated else None)
        axes[2].annotate(f"{observed}/{n}" + ("*" if truncated else ""),
                         (center,fraction),xytext=(0,4),textcoords="offset points",
                         ha="center",fontsize=8)
        if endpoint_count!="":
            remote=100*int(endpoint_count)/n
            axes[2].bar(deadline+width/2,remote,width=width,color="C2",alpha=.8,hatch="//" if e.get("receipt_deadline_status")=="UNKNOWN" else None)
            axes[2].annotate(f"{endpoint_count}/{n}",(deadline+width/2,remote),xytext=(0,4),textcoords="offset points",ha="center",fontsize=8)
    if ingress:
        from matplotlib.patches import Patch
        axes[2].legend(handles=[Patch(color="C0",label="Local MAC/IP emitted"),Patch(color="C2",label="Both Type-2 forms received at every remote leaf")],loc="lower right",fontsize=8)
    axes[2].axhline(100,color="grey",linestyle="--",alpha=.6)
    axes[2].set_ylim(0,116)
    axes[2].set_ylabel("Robots by deadline (%)")
    axes[2].set_xlabel("Elapsed time since capture began (seconds)")
    axes[2].set_title("Expected advertisements by cycle deadline (T or next actual move, whichever comes first)",fontsize=9,loc="left")

    for ax in axes:
        ax.grid(True, alpha=0.25)
        for cycle in cycles:
            if cycle.get("start_epoch"):
                ax.axvline(float(cycle["start_epoch"]) - zero,
                           color="grey", linestyle=":", alpha=0.5)
    axes[0].set_title(
        "Clockwise EVPN mobility | {} robots | {} cycles | requested T={}s".format(
            details["robot_count"], details["cycles_requested"], details["requested_T_seconds"]))
    timing_note = ("Dots: actual query completion times." if modern else
                   "Legacy dots: sweep-start times only; individual query times unknown.")
    if prefix_style == "hybrid":
        route_note = (timing_note + " Lines are visual guides, not measured intermediate states.\n"
                      "Dashed colored lines: > {:g} s between observations of that series; no values carried forward.".format(gap_limit))
    else:
        route_note = timing_note + (" Horizontal bars: query time bounds." if modern else "")
    note_ax.text(
        0.5, 0.5,
        route_note + "\nGrey vertical dotted lines: actual cycle starts; faint colored horizontals: last pre-move observations.\n* Shortened deadline window. Final deadline hypothetical; packet receipts do not prove RIB or FIB installation.",
        transform=note_ax.transAxes, ha="center", va="center", fontsize=8.5,
    )
    out = folder / ("summary_signaling_over_time.png" if prefix_style == "hybrid"
                    else "summary_signaling_observations_only.png")
    fig.savefig(out, dpi=170)
    plt.close(fig)
    print("Created", out)

    fig, ax = plt.subplots(figsize=(10, 3.8), constrained_layout=True)
    ax.plot(x, [num(r, "probe_loss_pct") for r in series],
            marker=".", label="Controller probe loss in bin (%)")
    for cycle in cycles:
        if cycle.get("start_epoch"):
            ax.axvline(float(cycle["start_epoch"]) - zero, color="grey", linestyle=":", alpha=0.5)
    ax.set_xlabel("Elapsed seconds since capture began")
    ax.set_ylabel("Failed ICMP probes (%)")
    ax.set_ylim(bottom=0)
    ax.grid(True, alpha=0.25)
    ax.legend(fontsize=9)
    ax.set_title("Controller-to-moving-robot reachability (all selected identities)")
    loss_path = folder / "summary_controller_probe_loss.png"
    fig.savefig(loss_path, dpi=170)
    plt.close(fig)
    print("Created", loss_path)

    if cycles:
        c = [int(row["cycle"]) for row in cycles]
        # Optional third panel: recovery is a separate postprocessing step.
        # No change to the existing plot if its CSV has not been generated.
        recovery_path = folder / "cycle_recovery_summary.csv"
        recovery_rows = read(recovery_path) if recovery_path.is_file() else []
        panel_count = 3 if recovery_rows else 2
        fig, axes = plt.subplots(panel_count, 1,
                                 figsize=(10, 8.4 if recovery_rows else 6),
                                 sharex=True, constrained_layout=True)
        axes[0].bar([v - 0.2 for v in c],
                    [num(r, "observed_robot_type2_advertisements") for r in read(folder / "ring_cycle_summary.csv")],
                    width=0.4, label="Robot advertisements")
        axes[0].bar([v + 0.2 for v in c],
                    [num(r, "observed_robot_type2_withdrawals") for r in read(folder / "ring_cycle_summary.csv")],
                    width=0.4, label="Robot withdrawals")
        axes[0].legend(fontsize=9)
        axes[0].set_ylabel("Type-2 NLRIs in cycle window")
        axes[1].plot(c, [num(r, "actual_T_seconds") for r in cycles],
                     marker="o", label="Achieved start-to-start T")
        axes[1].plot(c, [num(r, "apply_seconds") for r in cycles], marker="s", label="Movement batch duration")
        axes[1].plot(c, [num(r, "schedule_lag_seconds") for r in cycles], marker="x", label="Schedule lag")
        axes[1].axhline(details["requested_T_seconds"], linestyle="--",
                        label="Requested T")
        axes[1].set_ylabel("Seconds")
        axes[1].legend(fontsize=9)
        if recovery_rows:
            # Only robots with an observed failed probe are included in
            # median/max confirmation times; no-loss and unconfirmed cycles
            # are shown in the dedicated recovery audit graphs.
            by_cycle = {int(r["cycle"]): r for r in recovery_rows}
            med = [num(by_cycle.get(v, {}), "median_confirmed_seconds") for v in c]
            max_rec = [num(by_cycle.get(v, {}), "max_confirmed_seconds") for v in c]
            axes[2].plot(c, med, marker="s", label="Median confirmed recovery")
            axes[2].plot(c, max_rec, marker="o", label="Slowest confirmed recovery")
            axes[2].axhline(details["requested_T_seconds"], linestyle="--",
                            label="Requested T")
            axes[2].set_ylabel("Recovery from cycle start (s)")
            axes[2].set_ylim(bottom=0)
            axes[2].legend(fontsize=9)
        axes[-1].set_xlabel("Cycle number")
        axes[-1].xaxis.set_major_locator(MaxNLocator(integer=True))
        for ax in axes:
            ax.grid(True, alpha=0.25)
        axes[0].set_title("Mobility signaling and achieved T per cycle")
        out2 = folder / "summary_per_cycle.png"
        fig.savefig(out2, dpi=170)
        plt.close(fig)
        print("Created", out2)

    # Offline, event-driven progress: no extra FRR queries or packet generation.
    if outstanding_path.exists():
        outstanding = read(outstanding_path)
        if outstanding and cycles:
            fig, axs = plt.subplots(len(cycles), 1, figsize=(11, 2.3*len(cycles)+1.1),
                                   sharex=True, squeeze=False, constrained_layout=True)
            for cycle, ax in zip(cycles, axs[:,0]):
                k=int(cycle["cycle"])
                data=[r for r in outstanding if int(r["cycle"])==k]
                if not data: continue
                t=[num(r,"elapsed_from_cycle_start_seconds") for r in data]
                ax.step(t,[num(r,"expected_not_yet_advertised") for r in data],where="post",
                        label="Expected identities not yet advertised",color="C0")
                if any(math.isfinite(num(r,"reconnected_not_yet_advertised")) for r in data):
                    ax.step(t,[num(r,"reconnected_not_yet_advertised") for r in data],where="post",
                            label=("Programming + verification batch returned, not yet advertised" if details.get("combine_verify") else "Combined IP/MAC/route batch completed, not yet advertised" if details.get("live_order")=="ip_first_combined" else "IP/MAC configuration completed, not yet advertised" if details.get("live_order")=="mac_first" else "MAC change completed, not yet advertised" if details.get("movement_mode")=="live" else "Link-up command completed, not yet advertised"),color="C1")
                else:
                    ax.text(.99,.92,"Attachment command timing unavailable",ha="right",va="top",transform=ax.transAxes,fontsize=8)
                d=next((r for r in data if r["is_deadline"]=="1"),None)
                if d:
                    ax.axvline(num(d,"elapsed_from_cycle_start_seconds"),color="grey",linestyle="--",label="Evaluated deadline")
                    ax.scatter([num(d,"elapsed_from_cycle_start_seconds")],[num(d,"expected_not_advertised_strictly_before_deadline")],color="C0",s=20,zorder=4)
                ax.set_ylabel(f"Cycle {k}\nRobots")
                ax.set_ylim(0,max(1,int(data[0]["expected_identities"])*1.08))
                ax.grid(alpha=.2); ax.legend(fontsize=8,loc="upper right")
            axs[-1,0].set_xlabel("Seconds since each actual cycle start (lines end at next move / observation end)")
            fig.suptitle("Outstanding expected MAC/IP advertisements — not FRR queue depth or remote route state")
            path=folder/"summary_outstanding_advertisements.png"
            fig.savefig(path,dpi=170); plt.close(fig); print("Created",path)

    if endpoints and ingress:
        fig, (ax, ax2)=plt.subplots(2,1,figsize=(11,7),constrained_layout=True,sharex=True)
        keys=sorted(endpoints)
        for key,label,marker in (("last_expected_remote_advertisement_seconds","Last required remote advertisement","o"),("last_expected_remote_withdrawal_seconds","Last required remote withdrawal","s"),("rib_all_correct_observed_seconds","All 5 RIBs observed correct (sampled)","^")):
            ax.plot(keys,[num(endpoints[k],key) for k in keys],marker=marker,label=label,linestyle="None")
        ax.axhline(float(details["requested_T_seconds"]),color="grey",linestyle="--",label="Movement deadline")
        ax.set_ylabel("Seconds from cycle start"); ax.legend(fontsize=8); ax.grid(alpha=.25)
        ax.set_title("Endpoint completion within observed cycle window — missing markers = incomplete or unknown")
        ax2.bar([k-.18 for k in keys],[num(endpoints[k],"robots_all_remote_advertisements_by_T") for k in keys],width=.36,label="All remote leaves received both forms")
        ax2.bar([k+.18 for k in keys],[num(endpoints[k],"robots_leaf5_both_advertisements_by_T") for k in keys],width=.36,label="Controller leaf received both forms")
        ax2.axhline(float(details["robot_count"]),color="grey",linestyle="--")
        ax2.set(xlabel="Movement cycle",ylabel="Robots",xticks=keys); ax2.legend(fontsize=8); ax2.grid(alpha=.25)
        fig.savefig(folder/"summary_endpoint_convergence.png",dpi=170); plt.close(fig); print("Created",folder/"summary_endpoint_convergence.png")

    # TCP is optional and never occupies a panel in the primary dashboard.
    if any(math.isfinite(num(r,"bgp_tcp_sendq_max_bytes")) for r in series):
        fig, ax = plt.subplots(figsize=(10,3.8),constrained_layout=True)
        for key,label in (("bgp_tcp_sendq_max_bytes","Send-Q"),("bgp_tcp_recvq_max_bytes","Recv-Q")):
            ax.plot(x,[num(r,key) for r in series],linestyle="None",marker="o",markersize=3,label=label)
        for cycle in cycles:
            ax.axvline(float(cycle["start_epoch"])-zero,color="grey",linestyle=":",alpha=.5)
        ax.set(xlabel="Elapsed seconds (bin centers)",ylabel="TCP queued bytes",title="Optional BGP socket queues (not FRR internal queues)")
        ax.set_ylim(bottom=0); ax.grid(alpha=.25); ax.legend()
        fig.savefig(folder/"summary_tcp_queues.png",dpi=150); plt.close(fig)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", help="Ring experiment result directory")
    parser.add_argument("--prefix-style", choices=("hybrid", "observations"), default="hybrid",
                        help="Hybrid connected guides (default) or observations-only detail")
    args = parser.parse_args()
    plot(args.folder, args.prefix_style)
