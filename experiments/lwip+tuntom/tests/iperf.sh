#!/usr/bin/env bash
# Run only inside the disposable namespace created below.
set -euo pipefail

exec unshare -n -- bash -euo pipefail -s -- "$@" <<'PRIVATE_NET'

demo=${1:?path to mitm_demo}
mode=${2:-v5}
direction=${3:-up}
duration=${4:-5}
iperf=${IPERF3:-iperf3}
case "$mode" in direct|raw|v5|mtu1500) ;; *) exit 2 ;; esac
case "$direction" in up|down) ;; *) exit 2 ;; esac
[[ $duration =~ ^[1-9][0-9]*$ ]]
tmp=$(mktemp -d)
proxy=
server=

# Reap both processes even if the client times out.
cleanup() {
    for pid in "$proxy" "$server"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" || true
        fi
    done
    cat "$tmp"/*.log >&2
    rm -f "$tmp/server.log" "$tmp/proxy.log"
    rmdir "$tmp"
}
trap cleanup EXIT

ip link set lo up
ip tuntap add dev vt0 mode tun
ip addr add 198.51.100.7/32 dev vt0
ip link set vt0 up
ip route add 203.0.113.9/32 dev vt0
"$iperf" -s -1 -B 127.0.0.1 -p 5201 >"$tmp/server.log" 2>&1 &
server=$!
host=127.0.0.1
port=5201

if [[ $mode != direct ]]; then
    unset VTCP_RAW_CONTROL VTCP_MTU1500
    if [[ $mode == mtu1500 ]]; then export VTCP_MTU1500=1; fi
    if [[ $mode == raw ]]; then export VTCP_RAW_CONTROL=1; fi
    "$demo" iperf >"$tmp/proxy.log" 2>&1 &
    proxy=$!
    for attempt in {1..100}; do
        if grep -q '^ready' "$tmp/proxy.log"; then break; fi
        kill -0 "$proxy"
        sleep .05
    done
    grep -q '^ready' "$tmp/proxy.log"
    host=203.0.113.9
    port=8080
fi

options=()
if [[ $direction == down ]]; then options+=(-R); fi
sleep .15
timeout "$((duration+10))" "$iperf" -c "$host" -p "$port" -t "$duration" -J "${options[@]}"
wait "$server"
server=
if [[ -n "$proxy" ]]; then
    kill "$proxy"
    wait "$proxy"
    proxy=
    grep -q '^flows=2 ' "$tmp/proxy.log"
fi
PRIVATE_NET
