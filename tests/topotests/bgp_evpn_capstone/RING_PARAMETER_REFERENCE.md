# Capstone EVPN mobility — ring test parameter reference

**Profile:** `ring_scalability_v2` | December 8, 2026 | 200-robot persistent ICMP / combined verification workflow

## 1. Installation and quick start

Extract `capstone_ring_defaults_v2_UPDATE.zip` into `/home/frr/frr/tests/topotests/bgp_evpn_capstone` (inside the FRR container). This replaces only `run_ring.py`, `offline_ring_defaults_selftest.py`, and this reference from the earlier launcher update. No FRR C code, topology or experiment implementation is replaced. Keep the latest working scalable test, combined verification fix (or working one-process `ip -j -batch` variant), persistent probe and CPU modules, and existing analysis scripts installed. No FRR rebuild needed.

```bash
cd /home/frr/frr/tests/topotests/bgp_evpn_capstone
python3 offline_ring_defaults_selftest.py
python3 run_ring.py 200 4 12 --dry-run
sudo -E python3 run_ring.py 4 4 12
sudo -E python3 run_ring.py 200 8 12
```

Syntax: `sudo -E python3 run_ring.py ROBOTS [CYCLES] [T] [--workers N] [--moving N] [--set NAME=VALUE ...] [--dry-run]`.

The only required input is the configured base robot count (or the corresponding environment variable). Cycles default to 4; T defaults to 12 seconds. It is good practice to specify all three in formal experiments. The requested worker count defaults to the moving robot count (including any extra configured robots if all move). Explicit overrides are capped at the moving population by the mover: `min(requested workers, moving robots)`. The launcher does not raise the existing population/subnet limit: 200 is the currently supported maximum, pending the separate generator and subnet expansion. One cycle is one clockwise hop; four cycles return the identities to their initial leaves.

The launcher supplies defaults **before pytest imports the topology**, using the same environment variables as the existing code. Raw `pytest` is unchanged. The launcher invokes `python3 -m pytest -s -v test_evpn_capstone.py -k test_clockwise_ring_mobility` using its own Python interpreter, with the script directory as the working directory. It checks that the installed source contains markers for scalable mobility, persistent probes, CPU monitoring and combined verification. This is a compatibility guard, not a live validation.

## 2. Effective settings and precedence

From lowest to highest priority: profile defaults → inherited environment variables → repeatable `--set NAME=VALUE` → explicit positional arguments / `--workers` / `--moving`. The dynamic defaults below are derived only when no override exists. An inherited `CAPSTONE_RING_ROBOTS` overrides the all-moving default, even if a positional robot count is supplied. Check the printed configuration; unset stale exported variables when needed. `--dry-run` prints all effective settings without creating an output directory or launching the test. `--set` rejects unknown names. Existing environmental values outside the profile still pass through to pytest.

Each real run prints the complete profile and writes `ring_launch_config.json` in the result directory before pytest starts. It contains requested configuration, derived population/worker count, command and UTC timestamp. The launcher refuses to write into an existing nonempty result directory. The regular `ring_metadata.json` and `capture_manifest.json` remain the authoritative records of actual test execution. The launcher log records the requested setup, not proof that every option was used or that the test passed.

## 3. Population, workload and scheduling

| Environment variable | Profile default | Accepted values / effect |
|---|---|---|
| `CAPSTONE_ROBOT_COUNT` | Required (`ROBOTS`) | Configured base mobile robot population; integer multiple of 4, at least 4. Does not include controller. Current topology supports up to 200 total. |
| `CAPSTONE_EXTRA_PER_LEAF` | `0` | Nonnegative integer; add this many configured robots per robot leaf. Total = base + 4 × extra. Normally leave at zero. |
| `CAPSTONE_RING_ROBOTS` | All configured robots | Moving subset, multiple of 4, 4 through total. `--moving N`. Remaining configured robots stay in place. |
| `CAPSTONE_RING_CYCLES` | `4` | Positive integer; number of scheduled rotations. `CYCLES` positional argument. |
| `CAPSTONE_RING_T` | `12.0` | Positive finite seconds between scheduled cycle starts, not time to wait after a move. `T` positional argument. Overruns logged rather than hidden. |
| `CAPSTONE_RING_BASELINE` | `3.0` | Nonnegative seconds of pre-movement observation after priming. |
| `CAPSTONE_RING_RECOVERY` | `max(5, T)` | Nonnegative seconds after final movement (or failed movement) for observing recovery; not an extension of the per-cycle T deadline. |
| `CAPSTONE_RING_WORKERS` | Moving robot count | Positive integer; maximum concurrent movement workers, capped at moving population. `--workers N`. More workers need not mean faster movement. |

## 4. Movement and neighbor learning

| Environment variable | Profile default | Accepted values / effect |
|---|---|---|
| `CAPSTONE_RING_MOVE_MODE` | `live` | `live`: keep interfaces UP while reassigning identities. `down_up`: disconnect, program, reconnect (legacy comparison). |
| `CAPSTONE_RING_EXEC_BACKEND` | `batch` | `batch`: use ordered iproute2 batches where supported. `legacy`: individual commands. |
| `CAPSTONE_RING_LIVE_ORDER` | `ip_first_combined` with live+batch; otherwise `ip_first` | `ip_first`: globally flush IPs, assign IP/route, then change MACs. `mac_first`: flush, change MACs, then assign IP/route. `ip_first_combined`: global IP flush barrier, then per-host IP → MAC → route batch. Requires batch backend in live mode. Irrelevant to down_up. |
| `CAPSTONE_RING_COMBINE_VERIFY` | `1` for live+batch+ip_first_combined, else `0` | `1`: verify identity in same namespace invocation as programming; `0`: separate verification phase. Requires local verification enabled (ring test enables it). Exact number of ip processes depends on installed fix variant. |
| `CAPSTONE_LEAF_ARP_ACCEPT` | `1` | Enables unsolicited ARP learning at leaf L2VNI SVI during setup. Current ring test requires `1`; disabling is rejected. |
| `CAPSTONE_RING_POST_MOVE_ACTION` | `none` | `none`: no explicit post-move command; `garp`: explicit gratuitous ARP; `gateway_arp`: ARP request to gateway; `gateway_ping`: ping gateway. ARP modes require iputils-arping. These actions follow local movement verification in the current mover. |
| `CAPSTONE_RING_FINAL_PING` | `0` | `0`: no extra final controller ping; `1`: enable final ping check. Separate from continuous probes; may stimulate learning after capture/measurement, so leave off for stress comparisons. |

The ring test also passes `kernel_arp_notify=True` and `verify_local_state=True` to RingMover and disables the legacy gateway-ping trigger. These are code-level choices, not independent environment parameters. The supervisor's FRR patch must already be installed in the running FRR build; the launcher cannot install or verify it. The global IP-flush barrier remains; an ip batch is ordered, not atomic. Combined verification removes one namespace invocation per host but does not prove exact MAC-change time. Keep track of which combined verification fix (single ip process vs compatibility two-process version) is installed.

## 5. Controller probes and CPU monitoring

| Environment variable | Profile default | Accepted values / effect |
|---|---|---|
| `CAPSTONE_RING_ENABLE_PROBES` | `1` | `1`: controller continuously probes each moving robot IP. `0`: no continuous controller probes (diagnostic; can substantially alter EVPN neighbor learning and baseline). |
| `CAPSTONE_RING_PROBE_BACKEND` | `persistent` | `persistent`: one reusable ICMP datagram socket per worker. `subprocess`: launches ping for each attempt. Only relevant when probes enabled. |
| `CAPSTONE_RING_PROBE` | `0.2` | Positive finite seconds, target start-to-start probe interval per robot. Actual rate can be lower because attempts are sequential and timeouts/scheduling intervene. |
| `CAPSTONE_RING_CPU_SAMPLE` | `1.0` | Positive finite seconds between requested `/proc` CPU samples; `0` disables. Measures visible Linux/VM system, per-core and tracked processes; not Docker-only CPU. |

Persistent ICMP uses a one-second reply deadline and one outstanding request per worker. The subprocess backend uses `ping -W 1` with a 2.5-second subprocess timeout. No independent timeout environment variable is exposed. Disabling probes is not equivalent to removing only process overhead; it changes data-plane learning stimulus.

## 6. Captures, route sampling and visualization

| Environment variable | Profile default | Accepted values / effect |
|---|---|---|
| `CAPSTONE_RING_SAMPLE` | `0.5` | Positive finite seconds; requested RIB sampling interval. Actual sweep gaps may be longer. |
| `CAPSTONE_RING_LEAF_INGRESS` | `1` | `1`: capture inbound BGP on both spine-facing links of all five leaves (10 extra captures); needed for receiver-side deadline evidence. `0`: disable. |
| `CAPSTONE_RING_ROUTE_KEYS` | `1` | `1`: store exact EVPN route keys for all-leaf RIB correctness audit. `0`: disable keys (prefix counts alone do not establish correctness). |
| `CAPSTONE_RING_CAPTURE_ARP` | `0` | `1`: capture inbound ARP on all interfaces of robot leaves (4 additional capture processes); use for neighbor-learning diagnosis. `0`: off for scalability. |
| `CAPSTONE_RING_SPINE_EGRESS` | `0` | `1`: add leaf5 outbound and both spines' outbound links to five leaves (12 additional BGP captures). `0`: omit extra captures. |
| `CAPSTONE_RING_TCP_SAMPLE` | `0` | Positive finite seconds for TCP Send-Q/Recv-Q sampling via `ss`; `0` disables. These are socket queue measurements, not internal BGP work queues. |
| `ENABLE_LIVE_ROUTE_GRAPH` | `false` | `true` / `false` (literal strings): enables/disables separate visualizer route sampling. Off for performance comparisons. |
| `VISUALIZER_URL` | `http://127.0.0.1:5000` | Visualizer service URL, relevant only if graph enabled; original source option. |
| `ROUTE_SAMPLE_INTERVAL_SECONDS` | `1.0` | Requested separate visualizer sampling interval in seconds; older source clamps to at least 0.5. Not the ring RIB interval. |
| `CAPSTONE_RING_OUTPUT_DIR` | Automatic | Fresh directory, absolute or relative to script directory; automatic `mobility_results/ring_<moving>robots_<cycles>cycles_T<interval>_<UTC timestamp>`. |

Eight outbound BGP captures on robot leaves are always part of RingObservation; the normal profile has 18 BGP capture processes (8 outgoing + 10 incoming), and no ARP or spine-egress extras. CPU monitoring is retained for scalability. Changing monitoring options can change simulator workload and available evidence; do not compare measurements as though the workloads were identical.

## 7. Common experiment commands

```bash
# Main scaling profile, 4 cycles, T12, one worker per moving robot
sudo -E python3 run_ring.py 200
# Explicit workload (recommended for report)
sudo -E python3 run_ring.py 200 4 12
# Override to eight cycles
sudo -E python3 run_ring.py 200 8
# Four-cycle comparison, 128 vs 200 workers
sudo -E python3 run_ring.py 200 4 12 --workers 128
sudo -E python3 run_ring.py 200 4 12 --workers 200
# Separate verification, same worker count
sudo -E python3 run_ring.py 200 4 12 --workers 128 --set CAPSTONE_RING_COMBINE_VERIFY=0
# Original subprocess ping
sudo -E python3 run_ring.py 200 8 12 --set CAPSTONE_RING_PROBE_BACKEND=subprocess
# No controller ping, no explicit ARP
sudo -E python3 run_ring.py 4 8 12 --set CAPSTONE_RING_ENABLE_PROBES=0 --set CAPSTONE_RING_CAPTURE_ARP=1
# No controller ping, explicit gateway ARP
sudo -E python3 run_ring.py 4 8 12 --set CAPSTONE_RING_ENABLE_PROBES=0 --set CAPSTONE_RING_POST_MOVE_ACTION=gateway_arp --set CAPSTONE_RING_CAPTURE_ARP=1
# Four active movers in an eight-robot topology
sudo -E python3 run_ring.py 8 4 12 --moving 4
# Legacy down/up (automatic compatible live-order / verification defaults)
sudo -E python3 run_ring.py 48 8 12 --set CAPSTONE_RING_MOVE_MODE=down_up
# Probe interval and CPU sample override with existing environment syntax
CAPSTONE_RING_PROBE=0.5 CAPSTONE_RING_CPU_SAMPLE=2.0 sudo -E python3 run_ring.py 200 8 12
```

Use `--dry-run` with any example to verify the effective configuration before launching. To see the syntax: `python3 run_ring.py --help`. If an incompatible legacy combination has been explicitly exported, unset the stale override or specify `--set CAPSTONE_RING_COMBINE_VERIFY=0` and a compatible live order.

## 8. Analysis commands (unchanged)

```bash
RESULT=$(ls -dt mobility_results/ring_* | head -n 1)
sudo -E python3 analyze_ring.py "$RESULT"
sudo -E python3 plot_ring.py "$RESULT"
sudo -E python3 summarize_probe_cpu.py "$RESULT"
```

Use the actual printed output directory if overridden. Verify `ring_metadata.json` reports all requested cycles completed before treating an archive as a valid full experiment. Keep `ring_launch_config.json`, `ring_metadata.json`, `capture_manifest.json`, CPU samples, movement timing and raw captures for reproducibility. The deadline / RIB analysis is unchanged. Faster automation does not imply that every MAC/IP route converged; report missing advertisements, observation gaps and timing separately.

## 9. Other test modes (not changed by this update)

The following are additional environment variables present in the older full test source available for review. They are **not ring-launcher options** and should be used with the corresponding original pytest test. Their presence/defaults in the user's current checkout have not been independently verified; consult the local source. The launcher deliberately does not globally enable controller probes or combined verification for these tests.

| Parameter | Older source default | Purpose |
|---|---|---|
| `CAPSTONE_MOVES` | `1` | Single-robot test, one or two movements. |
| `CAPSTONE_OUTPUT_DIR` | `mobility_results/moves_<requested>` | Single-robot output. |
| `CAPSTONE_AUTO_MACIP_MOVE_MODE` | `down_up` | Automatic MAC/IP regression movement mode. |
| `CAPSTONE_AUTO_MACIP_OUTPUT_DIR` | `mobility_results/auto_macip_<UTC>` | Regression output. |
| `CAPSTONE_TIMELINE_ROBOTS` | `2` | Two or four robots in detailed timeline diagnostic. |
| `CAPSTONE_TIMELINE_MOVE_MODE` | `live` | Timeline live or down_up. |
| `CAPSTONE_TIMELINE_QUIET` | `2` | Quiet interval before optional traffic. |
| `CAPSTONE_TIMELINE_AFTER` | `3` | Observation after quiet phase. |
| `CAPSTONE_TIMELINE_POST_PING` | `1` | Optional explicitly marked ping after quiet period. |
| `CAPSTONE_TIMELINE_FLUSH_GW_NEIGH` | `0` | Optional gateway-neighbor flush in timeline test. |
| `CAPSTONE_TIMELINE_OUTPUT_DIR` | automatic | Timeline output. |

The student cookbook also mentions older packet-visualizer switches (`ENABLE_LIVE_PACKET_GRAPH`, `AUTO_OPEN_PACKET_CHART_WINDOW`, `PACKET_SAMPLE_INTERVAL_SECONDS`); these are not verified as consumed by the current ring code. They are not part of this profile. General FRR/MuNet/pytest settings and environment variables unrelated to this specific test are outside this reference.

## 10. Evidence and validation limits

Defaults selected from the December 8 combined verification 200-worker run (`ring_200robots_4cycles_T12p0_20261208T231347Z_combined200.zip`, ring metadata and capture manifest), the December 8 persistent probe and combined verification updates, and the latest scalable ring function supplied in the failure traceback (`Pasted text.txt`). The full source snapshot `current_setup.zip` is older and has a non-scalable ring test, so it is not used to overwrite the working checkout. The latest full `robot_population.py` is not available; the base-plus-extra formula is consistent with the available scaled test and latest traceback, but the actual installed generator owns population validation. No topology, FRR patch, probing, capture, or timing-analysis algorithm is modified by the launcher. It has been tested offline for configuration resolution; a live MuNet smoke test is still needed. The worker count now follows the moving robot count and the cycle default is four, per user request. One worker per robot has not been validated beyond 200 robots; use --workers to cap concurrency when scaling. For rigorous comparison, explicitly specify workload dimensions and repeat runs.
