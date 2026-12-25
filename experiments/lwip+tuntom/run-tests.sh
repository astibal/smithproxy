#!/usr/bin/env bash
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
build=${BUILD_DIR:-"$root/build-lwip-tuntom"}
suite=${1:-all}
section=${2:-all}

mode=Debug
coverage=ON

case "$suite" in
    bench|bulk|tls-bench|asymmetric)
        targets=(mitm_demo)
        sections='exchange|symmetric'
        if [[ $suite == asymmetric ]]; then sections='bulk|download|tls-upload|tls-download'; fi
        mode=Release
        coverage=OFF
        build=${BUILD_DIR:-"$root/build-lwip-bench"}
        ;;
    all)  targets=(mitm_demo tcp_checks); sections=all; filter='^(tcp|mitm)_' ;;
    mitm) targets=(mitm_demo); sections='exchange|symmetric|tls|tls-symmetric|admission'; filter='^mitm_' ;;
    tcp)  targets=(tcp_checks); sections='stream|adapter|index|topology|protocol|loss|reset|pressure|limits|early|partial'; filter='^tcp_' ;;
    *) echo "usage: $0 [all|mitm|tcp|bench|bulk|tls-bench|asymmetric] [section]" >&2; exit 2 ;;
esac

if [[ $suite == tcp && ${VTCP_ISOLATED:-OFF} == ON ]]; then
    sections+='|isolation'
fi

if [[ $section != all ]]; then
    if [[ ! $section =~ ^($sections)$ ]]; then
        echo "unknown $suite section: $section" >&2
        exit 2
    fi
    filter="^${suite}_${section}$"
fi

: "${LWIP_SOURCE:?set LWIP_SOURCE to the lwIP repository root}"
: "${TUNTOM_SOURCE:?set TUNTOM_SOURCE to the Tuntom repository root}"

cmake -S "$root" -B "$build" -DCMAKE_BUILD_TYPE="$mode" -DBUILD_TESTING=OFF \
    -DCMAKE_PROJECT_smithproxy_INCLUDE="$here/experiment.cmake" \
    -DLWIP_SOURCE="$LWIP_SOURCE" -DTUNTOM_SOURCE="$TUNTOM_SOURCE" \
    -DVTCP_PCB_BUCKETS="${VTCP_PCB_BUCKETS:-128}" \
    -DVTCP_ISOLATED="${VTCP_ISOLATED:-OFF}" \
    -DEXPERIMENT_COVERAGE="$coverage"
cmake --build "$build" --target "${targets[@]}" -j"${JOBS:-4}"

if [[ $suite == asymmetric ]]; then
    for route in bulk download tls-upload tls-download; do
        if [[ $section != all && $section != "$route" ]]; then continue; fi
        if [[ $route == tls-* ]]; then
            python3 "$here/tests/identity.py" "$build/mitm_demo" "$route"
        else
            "$build/mitm_demo" "$route"
        fi
    done
    exit 0
fi

if [[ $suite == tls-bench ]]; then
    runner=(python3 "$here/tests/identity.py" "$build/mitm_demo")
    if [[ $section != symmetric ]]; then "${runner[@]}" tls-bench; fi
    if [[ $section != exchange ]]; then "${runner[@]}" tls-bench-symmetric; fi
    exit 0
fi

if [[ $suite == bench || $suite == bulk ]]; then
    if [[ $section != symmetric ]]; then "$build/mitm_demo" "$suite"; fi
    if [[ $section != exchange ]]; then "$build/mitm_demo" "$suite-symmetric"; fi
    exit 0
fi

# Count only this run. Both test executables exercise the same engine.
mapfile -t notes < <(find "$build" \( -name engine.cpp.gcno -o -name packet_factory.cpp.gcno \) \
    -path '*/CMakeFiles/*' | grep -E '/(experiment_stack|mitm_demo)\.dir/')
for note in "${notes[@]}"; do
    data=${note%.gcno}.gcda
    if [[ -f $data ]]; then
        mv "$data" "$(mktemp "$build/previous.XXXXXXXX")"
    fi
done

ctest --test-dir "$build" -V -R "$filter" --timeout 20 --no-tests=error
for note in "${notes[@]}"; do
    if [[ -f ${note%.gcno}.gcda ]]; then
        gcov -n "$note" | grep -A1 -E "/(engine|packet_factory)\.cpp'"
    fi
done
