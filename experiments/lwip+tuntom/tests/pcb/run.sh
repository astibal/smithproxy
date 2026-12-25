#!/usr/bin/env bash
# Build the index patch alone, without the routed IPv4 patch or VTCP.
set -euo pipefail
: "${LWIP_SOURCE:?set LWIP_SOURCE to the lwIP repository root}"
here=$(cd "$(dirname "$0")" && pwd)
stack="$here/../../stack"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
cp -R "$LWIP_SOURCE/src" "$build/"
cd "$build"
patch --batch --fuzz=0 -p1 < "$stack/pcb-index.patch"

flags=(-std=gnu11 -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
       -fno-omit-frame-pointer -fno-pie -no-pie -I"$here" -I"$stack/port" -Isrc/include)
for family in 1:0 0:1 1:1; do
    for buckets in 1 128; do
        echo "IPv4:IPv6=$family buckets=$buckets"
        gcc "${flags[@]}" -DLWIP_IPV4="${family%:*}" -DLWIP_IPV6="${family#*:}" \
            -DLWIP_TCP_PCB_HASH_SIZE="$buckets" -DLWIP_TCP_PCB_HOT=1 \
            "$here/families.c" "$stack/clock.c" src/core/*.c src/core/ipv{4,6}/*.c -o families
        ./families
    done
done
