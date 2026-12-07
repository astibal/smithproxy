#!/usr/bin/env python3
"""Measure repeated detailed session-list snapshots over one CLI connection."""
import argparse, json, statistics, time

from admin_cli import AdminCli

def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[round((len(ordered) - 1) * fraction)]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--connections", type=int, default=256)
    p.add_argument("--samples", type=int, default=24)
    p.add_argument("--p95-limit-ms", type=float, default=1000)
    p.add_argument("--max-limit-ms", type=float, default=3000)
    p.add_argument("--timeout", type=float, default=6)
    a = p.parse_args()
    rows = []
    with AdminCli.from_environment() as cli:
        for sample in range(a.samples):
            level = 6 if sample % 2 == 0 else 8
            started = time.perf_counter_ns()
            output = cli.command(f"diag proxy session list {level}")
            elapsed = (time.perf_counter_ns() - started) / 1_000_000
            sessions = output.count("MitM|")
            if "timed out" in output:
                raise RuntimeError(f"snapshot {sample + 1}: timeout")
            if sessions < a.connections:
                raise RuntimeError(f"snapshot {sample + 1}: {sessions}/{a.connections} sessions")
            rows.append((elapsed, len(output.encode()), sessions))
    latencies = [row[0] for row in rows]
    result = {"connections": a.connections, "samples": len(rows), "levels": [6, 8],
              "latency_ms": {"min": min(latencies), "p50": statistics.median(latencies),
                             "p95": percentile(latencies, .95), "p99": percentile(latencies, .99),
                             "max": max(latencies)},
              "output_bytes_max": max(row[1] for row in rows),
              "sessions_min": min(row[2] for row in rows), "timeouts": 0}
    print(json.dumps(result, sort_keys=True))
    if result["latency_ms"]["p95"] > a.p95_limit_ms: raise RuntimeError("session-list p95 limit")
    if result["latency_ms"]["max"] > a.max_limit_ms: raise RuntimeError("session-list max limit")

if __name__ == "__main__": main()
