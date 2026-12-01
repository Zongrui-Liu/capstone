#!/usr/bin/env bash
set -euo pipefail

# Timing and robot-count options use the defaults in the existing scaling test
# when the corresponding CAPSTONE_* variables are unset. Extra arguments go to pytest.
container=frr-dev
checkout=/home/frr/frr
scaling_tools="$checkout/capstone_results/scaling_tools"
decoder="${CAPSTONE_TSHARK_DIR:-$scaling_tools/tshark-5.0.0rc2}"
container_path="$decoder/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

docker start "$container" >/dev/null

terminal=()
if [[ -t 0 && -t 1 ]]; then
    terminal=(-it)
fi

exec docker exec "${terminal[@]}" -u root \
    -w "$checkout/tests/topotests" \
    -e PATH="$container_path" \
    -e WIRESHARK_DATA_DIR="$decoder/share/wireshark" \
    -e PYTHONPATH="$scaling_tools" \
    -e CAPSTONE_ROBOTS_PER_LEAF \
    -e CAPSTONE_GC_STALE_SECONDS \
    -e CAPSTONE_BATCH_INTERVAL_SECONDS \
    -e CAPSTONE_RESULTS_DIR \
    -e CAPSTONE_TYPE2_EXTERNAL_CSV="${CAPSTONE_TYPE2_EXTERNAL_CSV:-1}" \
    -e ENABLE_LIVE_ROUTE_GRAPH="${ENABLE_LIVE_ROUTE_GRAPH:-false}" \
    -e ENABLE_LIVE_HOST_LOCATIONS \
    -e VISUALIZER_URL \
    "$container" bash -c '
        set -euo pipefail

        # Match the frr user that reads captures during offline decoding.
        if ! preferences=$(runuser -u frr -- "$1" -G currentprefs) ||
            ! grep -Eq "^#?bgp\.ext_msg:[[:space:]]+TRUE[[:space:]]*$" <<<"$preferences"; then
            printf "Extended BGP decoding is unavailable in %s. Set CAPSTONE_TSHARK_DIR to a compatible installation prefix inside Docker.\n" "$1" >&2
            exit 1
        fi
        printf "Using TShark with extended BGP decoding enabled at %s\n" "$1"
        shift
        exec python3 -B -m pytest -q -s -p capstone_scaling_expanded \
            bgp_evpn_capstone/test_evpn_ring_scaling.py "$@"
    ' run_ring_scaling "$decoder/bin/tshark" "$@"
