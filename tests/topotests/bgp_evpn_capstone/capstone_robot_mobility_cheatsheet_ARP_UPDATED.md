# Capstone robot mobility quick reference — scaled ring workflow

This sheet matches the `test_evpn_capstone.py` and helper modules in the updated package derived from `current_setup.zip`.

## Keep the experiment constant

- **4 clockwise ring rotations**, **3.0 seconds** between scheduled cycle starts (T), all robot identities moving in each cycle.
- L2VNI 1000 on leaf1–leaf4; controller remains on leaf5 / L2VNI 2000; VRF500 / L3VNI 500 unchanged.
- Default **32 robots = 8 per leaf** (4× the original 8); `CAPSTONE_ROBOT_COUNT` must be a multiple of four between 4 and 200.
- Uses original **IP/MAC identity rotation** on fixed host namespaces, not movement of a robot namespace between leaf ports.
- Main outcome: EVPN Type-2 advertisements and withdrawals over time, matched to the four actual movement timestamps.

## Preparation

From the FRR container, with `tests/topotests/bgp_evpn_capstone/` overlaid with the updated package and **existing leaf1–leaf5 `frr.conf`** files preserved:

```bash
cd /home/frr/frr/tests/topotests/bgp_evpn_capstone
```

Use `-k test_clockwise_ring_mobility` so unrelated tests cannot change host identities before the stress test. The capture helper already captures the BGP links; do not add `--pcap=all` by default.

## Run the standard experiment

32 robots (default, no controller probes):

```bash
ENABLE_LIVE_ROUTE_GRAPH=false \
CAPSTONE_ROBOT_COUNT=32 \
CAPSTONE_RING_ENABLE_PROBES=0 \
sudo -E pytest -s -v \
  test_evpn_capstone.py \
  -k test_clockwise_ring_mobility
```

For 4 / 8 / 12 / 16 robots, change only `CAPSTONE_ROBOT_COUNT` and keep all other settings unchanged. For example:

```bash
CAPSTONE_ROBOT_COUNT=12 CAPSTONE_RING_ENABLE_PROBES=0 \
ENABLE_LIVE_ROUTE_GRAPH=false sudo -E pytest -s -v \
  test_evpn_capstone.py \
  -k test_clockwise_ring_mobility
```

Extra robots without changing the base value: 16 plus 2 per leaf = **24 total**:

```bash
CAPSTONE_ROBOT_COUNT=16 CAPSTONE_EXTRA_PER_LEAF=2 \
CAPSTONE_RING_ENABLE_PROBES=0 ENABLE_LIVE_ROUTE_GRAPH=false \
sudo -E pytest -s -v \
  test_evpn_capstone.py \
  -k test_clockwise_ring_mobility
```

The ring test now sets and confirms `arp_accept=1` on leaves' `br1000`
and `arp_notify=1` on robots' `eth0` **before the baseline**, unless
`CAPSTONE_RING_ARP_ACCEPT=0` or `CAPSTONE_RING_ARP_NOTIFY=0` is explicitly
specified for controlled comparisons. `arp_settings_before.json` saves readbacks.

**Do not set** `CAPSTONE_RING_ROBOTS` to a conflicting value (it is now a legacy alias). Other mobility tests in this same file remain diagnostic and should not be run alongside the stress test in one pytest session.

## Process results into the supervisor graph

`test_clockwise_ring_mobility` writes a dated folder beneath `bgp_evpn_capstone/mobility_results/ring_...` containing `capture_manifest.json`, BGP PCAPs, `cycle_events.csv`, `identity_positions.csv`, `fabric_samples.csv`, `ring_metadata.json`, and `recovery_checks.csv`.

```bash
cd /home/frr/frr/tests/topotests/bgp_evpn_capstone
RESULT="mobility_results/ring_32robots_4cycles_T3p0_YYYYMMDDTHHMMSSZ"
sudo -E python3 analyze_ring.py "$RESULT"
sudo -E python3 plot_ring.py "$RESULT"
```

Replace the example `RESULT` name with the actual generated directory. `analyze_ring.py` requires `tshark`; plotting requires Python `matplotlib`.

**Primary:** `$RESULT/summary_signaling_over_time.png` (actual spelling in code).

**Optional advertisement cross-check:**

```bash
sudo -E python3 audit_ring_advertisements.py "$RESULT"
sudo -E python3 plot_ring_audit.py "$RESULT"
```

Controller probes are **off** by default; a probe-loss plot is therefore not generated. Set `CAPSTONE_RING_ENABLE_PROBES=1` in a separate run if recovery analysis is specifically needed; then run `analyze_recovery.py` and `plot_recovery.py` after capture/analysis.

## What the outputs mean

| Output | Interpretation |
|---|---|
| `cycle_events.csv` | Requested vs actual cycle starts, lag, operation duration; each cycle moves N identities |
| `identity_positions.csv` | Expected leaf of every IP/MAC identity after each cycle |
| `ring_bgp_type2_events.csv` | Decoded, timestamped Type-2 advertisements/withdrawals from scoped outbound captures |
| `ring_timeseries.csv` | Binned Type-2 counts, **leaf1–leaf5** Type-2 route counts, TCP socket queue sampling |
| `summary_signaling_over_time.png` | Main figure for supervisor |
| `ring_movement_audit_summary.csv` | Expected vs actually captured MAC/IP advertisements per cycle; absence is not conclusive failure |
| `recovery_checks.csv` | Post-run route and optional ping status; unknown VTEPs are not treated as success/failure |

A missing captured route update is **not proof** of a persistent wrong route. To prove the intended real-world failure, inspect the selected VTEP and forwarding state at the **specific intermediate cycle**, not only after cycle four (when identities are back at baseline).

## Running offline tests

```bash
cd /home/frr/frr/tests/topotests/bgp_evpn_capstone
sudo -E python3 -m unittest -v \
  test_robot_population_offline offline_ring_selftest \
  test_offline_integrity test_offline_recovery \
  test_offline_timeline test_classification
```

The live visualizer is optional and needs your repository's HTML templates and Flask dependencies. Leave `ENABLE_LIVE_ROUTE_GRAPH=false` for minimal-overhead signalling experiments.

## New: non-failing per-cycle route checks and five-leaf prefix monitoring

The 3-second/4-cycle schedule is unchanged. A background observer makes
**read-only** snapshots, enqueued immediately after each cycle (and at
baseline). Issues never cause a pytest assertion; observe the timestamps
and `crossed_next_cycle` before interpreting snapshots.

- `fabric_samples.csv`: `leaf1_type2_prefix_count` through `leaf5_type2_prefix_count`.
- `per_cycle_route_summary.csv`: matched/missing/wrong-VTEP routes on leaf5,
  and IP-neighbor status at each identity's destination leaf.
- `per_cycle_route_checks.csv`: one row per robot per checkpoint (cycle 0–4).
- `per_cycle_raw_cycle*.json`: FRR and kernel raw evidence for debugging.
- `arp_settings_before.json`: effective ARP settings before movement.
- Main `summary_signaling_over_time.png`: five leaf Type-2 trace lines in middle panel.

```bash
cd /home/frr/frr/tests/topotests/bgp_evpn_capstone
RESULT=$(ls -dt mobility_results/ring_* | head -n 1)
sudo -E python3 analyze_ring.py "$RESULT"
sudo -E python3 plot_ring.py "$RESULT"
sudo -E cat "$RESULT/per_cycle_route_summary.csv"
sudo -E cat "$RESULT/arp_settings_before.json"
```

For diagnosing GARP without adding controller pings, run the *same* robot
count and schedule twice with `CAPSTONE_RING_ARP_ACCEPT=0` and `=1`.
Use `CAPSTONE_RING_CAPTURE_ARP=1` to capture inbound ARP on all four robot
leaves (`arp_leaf*_any.pcap`) and `CAPSTONE_RING_DIAG_ZEBRA_ARP=1` to
capture FRR's local EVPN ARP cache at checkpoints. These are optional
instrumentation and may add overhead; use them consistently for A/B runs.

See `CAPSTONE_ARP_DIAGNOSTIC_README.md` for full A/B commands, exact
output classifications, and limitations.
