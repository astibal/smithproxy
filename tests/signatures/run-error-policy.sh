#!/usr/bin/env bash
# Build and measure the production signature policy in an isolated GCC build.
set -euo pipefail
source_dir="$(cd "$(dirname "$0")/../.." && pwd)"
build_dir=
output_dir=
patch_file=
jobs=4
while (($#)); do
    case "$1" in
        --source) source_dir="$2"; shift 2 ;;
        --build) build_dir="$2"; shift 2 ;;
        --output) output_dir="$2"; shift 2 ;;
        --diff) patch_file="$2"; shift 2 ;;
        --jobs) jobs="$2"; shift 2 ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done
if [[ -z "$build_dir" || -z "$output_dir" || -z "$patch_file" ]]; then
    echo "Usage: $0 --build DIR --output DIR --diff POLICY.diff [--source DIR] [--jobs N]" >&2
    exit 2
fi
mkdir -p "$output_dir"
cmake -S "$source_dir" -B "$build_dir" -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_CXX_STANDARD=17 -DSMITHPROXY_COVERAGE=ON \
    -DSMITHPROXY_ENABLE_NGTCP2=OFF -DSMITHPROXY_SIGNATURE_ROUNDTRIP_TESTS=ON \
    > "$output_dir/configure.log" 2>&1
cmake --build "$build_dir" --target sx_gtests_signature_roundtrip -j "$jobs" \
    > "$output_dir/build.log" 2>&1
# Do not mix measurements across source generations or previous test runs.
find "$build_dir" -name '*.gcda' -delete
: > "$output_dir/suites.txt"
failed=0
run_suite() {
    local name="$1" filter="$2"
    if "$build_dir/sx_gtests_signature_roundtrip" --gtest_filter="$filter" \
        > "$output_dir/$name.log" 2>&1; then
        echo "PASS $name" | tee -a "$output_dir/suites.txt"
    else
        echo "FAIL $name" | tee -a "$output_dir/suites.txt"
        failed=1
    fi
}
run_suite policy 'SignatureErrorPolicy.*:SignaturePolicyCoverage.*'
run_suite persistence 'Engines/SignatureRoundTrip.*'
run_suite matching 'Pcre2Match.*'
run_suite statistics 'SignatureStatistics.*'
python3 "$source_dir/tests/signatures/policy_coverage.py" \
    --source "$source_dir" --build "$build_dir" --diff "$patch_file" \
    --output "$output_dir/coverage.json" | tee "$output_dir/coverage.txt"
python3 - "$output_dir/coverage.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
if report['percent'] < 99:
    raise SystemExit('FAIL changed-line coverage below 99%')
print('PASS changed-line coverage >= 99%')
PY
exit "$failed"
