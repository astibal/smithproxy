#!/usr/bin/env bash
# Keep the real host's runtime sockets, logs and network out of this test.
set -euo pipefail
if (( EUID != 0 )); then
    echo "SKIP: root required to exercise --run-as"
    exit 77
fi

exec unshare --mount --net --pid --fork --mount-proc --propagation private bash -ec '
    mount -t tmpfs -o mode=0755 tmpfs /run
    mount -t tmpfs tmpfs /var/log
    mkdir /var/log/smithproxy
    ip link set lo up
    exec "$@"
' run-as "$@"
