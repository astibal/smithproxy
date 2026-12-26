#!/bin/bash
# Run only in the disposable networkd_new VM after the paired traffic comparison.
set -euo pipefail
[[ $(hostname) == networkd-new && -e /run/netns/client ]]
override=/run/systemd/system/smithproxy.service.d/recovery.conf
[[ ! -e $override ]]
mkdir -p "$(dirname "$override")"

restore() {
    rm -f "$override"
    systemctl daemon-reload
    systemctl restart smithproxy
}
trap restore EXIT

# Check both process identities and packet delivery. A live child by itself
# cannot prove that the restarted service restored its network privileges.
healthy() {
    core=$(systemctl show -p MainPID --value smithproxy)
    [[ $core -gt 1 ]] || return 1
    priv=$(pgrep -P "$core" -x sx_priv_broker) || return 1
    [[ $(ps -o uid= -p "$priv" | xargs) == 0 ]] || return 1
    broker=$(pgrep -P "$priv" -f '^/usr/bin/smithproxy-networkd --broker$') || return 1
    [[ $(ps -o uid= -p "$core" | xargs) == "$uid" ]] || return 1
    [[ $(ps -o uid= -p "$broker" | xargs) == 0 ]] || return 1
    nft list table inet smithproxy_networkd >/dev/null 2>&1 || return 1
    ip rule | grep -q 'fwmark 0x1/0x1 lookup 100' || return 1
    ip netns exec client python3 -c 'import socket; socket.create_connection(("198.51.100.10",80),1).close()' 2>/dev/null
}

wait_ready() {
    for attempt in {1..40}; do
        if healthy && [[ $broker != "$1" ]]; then return 0; fi
        sleep 1
    done
    journalctl -u smithproxy -n 25
    exit 1
}

for uid in 0 "$(id -u lab)"; do
    if [[ $uid != 0 ]]; then
        printf '[Service]\nExecStart=\nExecStart=/usr/bin/smithproxy --run-as lab\n' >"$override"
        systemctl daemon-reload
        systemctl restart smithproxy
    fi
    wait_ready 0
    for signal in TERM KILL; do
        initial_core=$core
        initial_priv=$priv
        initial_broker=$broker
        initial_invocation=$(systemctl show -p InvocationID --value smithproxy)
        kill -s "$signal" "$broker"
        wait_ready "$initial_broker"
        [[ $core == "$initial_core" && $priv == "$initial_priv" ]]
        [[ $(systemctl show -p InvocationID --value smithproxy) == "$initial_invocation" ]]
        [[ ! -e /proc/$initial_broker ]]
        echo "PASS uid=$uid signal=$signal core=$core priv=$priv networkd=$initial_broker->$broker TCP/80"
    done
done

# A recovered child must release its predecessor's entries on the next stop.
systemctl stop smithproxy
for family in -4 -6; do
    if ip "$family" rule | grep -q 'fwmark 0x1/0x1 lookup 100'; then exit 1; fi
    if ip "$family" route show table all | grep -q 'table 100 '; then exit 1; fi
done
if nft list tables | grep -q smithproxy_networkd; then exit 1; fi
echo 'PASS clean stop after crash recovery'
