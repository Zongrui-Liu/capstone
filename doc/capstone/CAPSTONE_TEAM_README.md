# Capstone EVPN capture setup

Run the commands in your **Ubuntu VM terminal** unless a step says to run them
inside Docker. The VM checkout can be at `~/src/frr` or `~/frr`. The project
uses the `frr-dev` container and mounts that checkout at `/home/frr/frr` inside
the container.

## 1. Get the team changes

Choose the path where you cloned the team's fork.

```bash
FRR_DIR="$HOME/src/frr"  # Set to "$HOME/frr" if you cloned there.
cd "$FRR_DIR"
git remote -v
git status --short
```

With a clean working tree and `origin` pointing to the team fork, update your
branch.

```bash
git switch capstone_v1
git pull --ff-only origin capstone_v1
```

If this is your first checkout of that branch, use these two commands instead.

```bash
git fetch origin capstone_v1
git switch --track origin/capstone_v1
```

The shared capture tools are available starting at `955f25cf93`. The verified
FRR master merge is `40740b2b78` and reaches teammates after it is pushed to
`origin/capstone_v1`. Use `git log --oneline -5` to see what you pulled.
If you cloned a different fork, fetch `capstone_v1` from the team repository.
[Team repository](https://github.com/Zongrui-Liu/capstone)

## 2. Check Docker and install missing tools

Start your existing container and check that its bind mount points at the
checkout you just updated.

```bash
docker start frr-dev
docker inspect frr-dev --format '{{range .Mounts}}{{println .Source "->" .Destination}}{{end}}'
docker exec frr-dev bash -c 'command -v ip ss ping arping dumpcap tshark'
docker exec frr-dev python3 -B -c 'import pytest, scapy; print("pytest", pytest.__version__)'
```

The mount should show your VM checkout as the source and `/home/frr/frr` as the
destination. The shared scaling launcher uses that destination. If you have
yet to create `frr-dev`, follow Sections 3–5 of the
[FRR development cookbook](https://github.com/Zongrui-Liu/capstone/blob/capstone_v1/doc/capstone/student_cookbook.md)
from your chosen checkout. The development image supplies the FRR build
dependencies and the Python test packages.

If any of the network or capture tools are missing, install them **inside the
container**. The Ubuntu `tshark` package also brings in `dumpcap`.

```bash
docker exec -u root frr-dev apt-get update
docker exec -u root frr-dev env DEBIAN_FRONTEND=noninteractive \
  apt-get install -y --no-install-recommends iproute2 iputils-ping iputils-arping tshark
```

## 3. Rebuild FRR when the source changes

| What you pulled | What to do |
| --- | --- |
| The upstream master merge, FRR C code, or FRR build changes | Rebuild and install FRR in the container before testing that revision. |
| Python tests, capture scripts, HTML, or documentation alone | Run the tests using the FRR build already installed for your source revision. |
| A missing package | Install it in the container. Use the development image setup if your container lacks the build or Topotest dependencies. |

The bind mount gives Docker the new source as soon as you pull. `make install`
updates the binaries that Topotests actually start. You can rebuild in the
existing development container.

From the VM, enter the container.

```bash
docker exec -it -w /home/frr/frr frr-dev bash
```

Run the following **inside the container** after the source update. The version
suffix records the source commit in the installed binary.

```bash
build_commit=$(git rev-parse --short HEAD)
./bootstrap.sh &&
./configure \
  --prefix=/usr --localstatedir=/var --sbindir=/usr/lib/frr --sysconfdir=/etc \
  --enable-vtysh --enable-pimd --enable-sharpd --enable-multipath=256 \
  --enable-user=frr --enable-group=frr --enable-vty-group=frrvty \
  --enable-snmp=agentx --enable-scripting --disable-doc \
  --with-pkg-extra-version="-capstone-$build_commit" &&
make -j"$(nproc)" &&
sudo make install &&
sudo ldconfig
/usr/lib/frr/bgpd --version
exit
```

## 4. Choose a TShark decoder

The capture test uses `dumpcap` to save packets and TShark to decode them after
the run. For Type-2 counts, the TShark **inside Docker** should report
`bgp.ext_msg: TRUE`. The Ubuntu 22.04 TShark we tested missed extended BGP UPDATEs
in some scaling captures. We verified TShark `5.0.0rc2` for this project.

Check for the verified decoder from your VM terminal. It is already installed
on Roy's VM. A teammate setting up a fresh checkout can install it in the next
step.

```bash
decoder=/home/frr/frr/capstone_results/scaling_tools/tshark-5.0.0rc2

if ! docker exec -u frr frr-dev test -x "$decoder/bin/tshark"; then
    printf '%s\n' 'Project TShark is missing. Follow "Install the verified decoder" below.'
elif docker exec -u root \
    -e WIRESHARK_DATA_DIR="$decoder/share/wireshark" \
    frr-dev runuser -u frr -- "$decoder/bin/tshark" -G currentprefs \
    | grep -E '^#?bgp\.ext_msg:[[:space:]]+TRUE[[:space:]]*$'; then
    printf '%s\n' 'Decoder ready for Section 5.'
else
    printf '%s\n' 'The decoder did not report bgp.ext_msg: TRUE. Check its installation.'
fi
```

If the check says `Decoder ready for Section 5`, keep `decoder` set in the same
terminal and go to Section 5. If you already have a different compatible
TShark build, set `decoder` in the check to its installation prefix inside
Docker. The prefix should contain `bin/tshark` and `share/wireshark`.

### Install the verified decoder if needed

Run the following once from the VM terminal if you need the verified version.
It builds the command-line offline decoder inside your development container
and installs it in the mounted checkout. Your package-provided `dumpcap`
continues to handle live captures. [Wireshark build guide](https://www.wireshark.org/docs/wsdg_html_chunked/ChSrcBuildFirstTime.html)
[Release SHA-256 checksum](https://www.wireshark.org/download/SIGNATURES-5.0.0rc2.txt)

```bash
docker exec -u root frr-dev apt-get update
docker exec -u root frr-dev env DEBIAN_FRONTEND=noninteractive \
  apt-get install -y --no-install-recommends \
  build-essential ca-certificates cmake curl flex bison ninja-build \
  pkg-config python3 python3-ply xz-utils libc-ares-dev libgcrypt20-dev \
  libglib2.0-dev libpcre2-dev libxml2-dev zlib1g-dev

docker exec -i -u frr frr-dev bash -s <<'BUILD_TSHARK'
set -euo pipefail
prefix=/home/frr/frr/capstone_results/scaling_tools/tshark-5.0.0rc2
cd "$(mktemp -d /tmp/capstone-tshark.XXXXXX)"
curl -fL --retry 3 \
  https://www.wireshark.org/download/src/all-versions/wireshark-5.0.0rc2.tar.xz \
  -o wireshark-5.0.0rc2.tar.xz
printf '%s  %s\n' \
  a36d20fdd30be4bdff9e6c397d7f66994ba2f80d98a35fbcff401d8e5f756759 \
  wireshark-5.0.0rc2.tar.xz | sha256sum --check
tar -xf wireshark-5.0.0rc2.tar.xz
cmake -S wireshark-5.0.0rc2 -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" \
  -DENABLE_RPATH_ORIGIN=ON \
  -DBUILD_wireshark=OFF -DBUILD_stratoshark=OFF -DBUILD_sharkd=OFF \
  -DBUILD_dumpcap=OFF -DENABLE_PCAP=OFF
cmake --build build --parallel 2
cmake --install build --strip
WIRESHARK_DATA_DIR="$prefix/share/wireshark" "$prefix/bin/tshark" -G currentprefs \
  | grep -E '^#?bgp\.ext_msg:[[:space:]]+TRUE[[:space:]]*$'
BUILD_TSHARK

decoder=/home/frr/frr/capstone_results/scaling_tools/tshark-5.0.0rc2
```

The first build can take a while. Git shares the runner and helper scripts.
The installed decoder and the generated captures stay in your VM checkout.

## 5. Run a capture test

### Main capstone mobility capture

Run from the VM terminal with `decoder` set from Section 4. Running the whole
test file includes the eight fabric checks before the `live_ring` capture.

```bash
docker exec -u root \
  -w /home/frr/frr/tests/topotests \
  -e PATH="$decoder/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -e WIRESHARK_DATA_DIR="$decoder/share/wireshark" \
  -e MOBILITY_ANNOUNCEMENT_METHOD=live_ring \
  -e ENABLE_LIVE_ROUTE_GRAPH=false \
  -e CAPSTONE_TYPE2_EXTERNAL_CSV=1 \
  frr-dev python3 -B -m pytest -q -s bgp_evpn_capstone/test_evpn_capstone.py
```

### Ring-scaling capture

Run from the VM terminal. The runner checks the decoder before it starts the
test.

```bash
CAPSTONE_TSHARK_DIR="$decoder" \
CAPSTONE_ROBOTS_PER_LEAF=6 \
CAPSTONE_GC_STALE_SECONDS=900 \
CAPSTONE_BATCH_INTERVAL_SECONDS=10 \
"$FRR_DIR/capstone_results/scaling_tools/run_ring_scaling.sh"
```

| Setting | What it controls | Default if omitted |
| --- | --- | --- |
| `CAPSTONE_ROBOTS_PER_LEAF` | Number of robots initially attached to each of the four robot leaves. The test increases the number moved per leaf from one up to this value. With `6`, there are 24 robots in the fabric and six batches moving 4, 8, 12, 16, 20, and 24 robots. | `20` robots per leaf |
| `CAPSTONE_GC_STALE_SECONDS` | Sets Linux IPv4 `gc_stale_time` on each robot leaf's access bridge for the run. Linux uses this value as an idle-age threshold during periodic ARP neighbor cleanup. The example uses `900` seconds (15 minutes). | `1200` seconds (20 minutes) |
| `CAPSTONE_BATCH_INTERVAL_SECONDS` | Time from the start of one batch to the start of the next. With `10`, batch starts are 10 seconds apart, and the final observation window lasts 10 seconds from the last batch's start. | `40` seconds |

Each interval needs to cover the host moves, ARP traffic, and duplicate-MAC
check. The test reports an error if those steps take the full interval or
longer.

### Live topology view

If the container was created with port 5000 published, start the visualizer
in a second VM terminal before each test that you want to watch.

```bash
docker exec -u frr frr-dev python3 -m pip install --user flask flask-socketio
docker exec -it -u frr -w /home/frr/frr/tests/topotests/bgp_evpn_capstone \
  frr-dev python3 -B visualizer_server.py
```

The package install is a one-time step when Flask or Flask-SocketIO is
missing. Open [the live topology](http://localhost:5000) in the VM browser.
Leave the visualizer terminal running while you start the test in another
terminal. The live topology shows the latest observed robot attachments.

## 6. Open the results on the VM

Look for `Offline Type-2 timeline` or `Ring scaling report` in the test output.
The path printed by Docker begins with `/home/frr/frr/`. On the VM the same
report is under `$FRR_DIR/capstone_results/evpn_capture_<timestamp>/analysis/`.
Switching branches keeps the existing result folders available.

Open `type2_timeline.html` and choose the matching `type2_events.csv` from the
same `analysis/` folder when the report prompts for it. To load the CSV
automatically, serve the folder from your VM terminal.

```bash
python3 -m http.server 8000 --bind 127.0.0.1 --directory "$FRR_DIR/capstone_results"
```

Open [the results directory](http://localhost:8000) in the VM browser, choose
the run, and open `analysis/type2_timeline.html`. Check the pytest summary for
pass or fail. The timeline shows MAC-only and MAC/IP advertisements and
withdrawals, with filters for the link and direction. The scaling report
also plots those counts by the number of robots moved in each batch. Both
spines may carry copies of the same route, and one BGP UPDATE can contain
multiple Type-2 NLRIs.

Keep the raw `.pcapng` files if you plan to re-decode the run. Keep each
`type2_timeline.html` with its matching CSV when you copy or share a report.
For an explicit `CAPSTONE_RESULTS_DIR` override, create that directory on the
VM first and use its mounted path inside Docker.
