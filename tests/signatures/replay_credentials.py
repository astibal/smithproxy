#!/usr/bin/env python3
"""Stream reassembled POST bodies into the production signature regression test.

Payloads are never written to disk or printed. Only aggregate counts and generic
failure diagnostics leave the pipeline. Run on the machine holding the captures.
"""
import argparse
import hashlib
import os
from pathlib import Path
import resource
import subprocess
import sys
import time


def main():
    """Dissect captures and feed payloads to the checked production matcher."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture_dir", type=Path)
    parser.add_argument("test_binary", type=Path)
    parser.add_argument("--deduplicate", action="store_true",
                        help="Match each distinct 2000-byte window once; count all bodies")
    parser.add_argument("--shards", type=int, default=1)
    parser.add_argument("--shard-index", type=int, default=0)
    args = parser.parse_args()
    if args.shards < 1 or not 0 <= args.shard_index < args.shards:
        parser.error("Require shards >= 1 and 0 <= shard-index < shards")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    captures = sorted(p for p in args.capture_dir.iterdir()
                      if p.suffix.lower() in {".pcap", ".pcapng"})
    if not captures:
        parser.error("No captures found")

    captures = captures[args.shard_index::args.shards]
    if not captures:
        parser.error("Selected shard has no captures")

    environment = dict(os.environ, SX_SIGNATURE_CORPUS_STDIN="1")
    matcher = subprocess.Popen(
        [str(args.test_binary.resolve()), "--gtest_filter=SignatureCorpus.*"],
        stdin=subprocess.PIPE, env=environment,
    )
    bodies = 0
    failed = 0
    unavailable = 0
    duplicates = 0
    seen = set()
    started = time.monotonic()
    try:
        for index, capture in enumerate(captures, 1):
            # Two-pass dissection performs TCP/HTTP reassembly. Disable content
            # decompression so matching sees encoded entity bytes as captured.
            result = subprocess.run([
                "tshark", "-n", "-2", "-r", str(capture),
                "-o", "tcp.desegment_tcp_streams:TRUE",
                "-o", "http.desegment_headers:TRUE",
                "-o", "http.desegment_body:TRUE",
                "-o", "http.decompress_body:FALSE",
                "-Y", 'http.request.method == "POST" && http.file_data',
                "-T", "fields", "-e", "http.file_data",
                "-E", "occurrence=a", "-E", "aggregator=,",
            ], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=180)
            if result.returncode:
                failed += 1
                continue

            for line in result.stdout.splitlines():
                for body in line.split(b","):
                    body = body.replace(b":", b"").strip()
                    if body == b"<MISSING>":
                        unavailable += 1
                        continue

                    if body:
                        if len(body) % 2 or any(c not in b"0123456789abcdefABCDEF" for c in body):
                            raise ValueError("Invalid hex field from capture dissection")

                        bodies += 1
                        if args.deduplicate:
                            fingerprint = hashlib.sha256(body[:4000].lower()).digest()
                            if fingerprint in seen:
                                duplicates += 1
                                continue

                            seen.add(fingerprint)

                        matcher.stdin.write(body + b"\n")

            matcher.stdin.flush()
            if index % 10 == 0 or index == len(captures):
                print(f"REPLAY files={index}/{len(captures)} bodies={bodies} "
                      f"read_errors={failed} missing_bodies={unavailable} duplicates={duplicates} elapsed={time.monotonic()-started:.1f}s",
                      flush=True)

    except (BrokenPipeError, subprocess.TimeoutExpired):
        print("Replay failed: matcher exited or capture dissection timed out", file=sys.stderr)
        failed += 1
    finally:
        try:
            matcher.stdin.close()
        except BrokenPipeError:
            pass

    status = matcher.wait(timeout=60)
    return 1 if failed or status else 0


if __name__ == "__main__":
    sys.exit(main())
