#!/usr/bin/env python3
"""Measure changed executable lines and GCC arcs; retain uncovered locations.

The input is a unified production diff against the pre-policy review. Generated
exception arcs are reported separately, never presented as decision coverage.
The report includes source hashes so stale data can be identified.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


def changed_lines(patch):
    result = {}
    name = None
    line = None
    for text in patch.read_text().splitlines():
        if text.startswith('+++ b/'):
            name = text[6:]
            line = None
        elif text.startswith('@@ '):
            line = int(re.search(r'\+(\d+)', text)[1])
        elif line is not None and text.startswith('+'):
            result.setdefault(name, set()).add(line)
            line += 1
        elif line is not None and text.startswith(' '):
            line += 1

    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--diff', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.source.resolve()
    scope = changed_lines(args.diff)
    counts = {name: {} for name in scope}
    arcs = {name: {} for name in scope}
    notes = sorted(args.build.rglob('*.gcno'))
    if not notes:
        raise SystemExit('No instrumentation notes found')

    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        for note in notes:
            # Include notes even without execution data: unexecuted objects must
            # remain in the denominator rather than disappearing from coverage.
            subprocess.run(['gcov', '-j', '-b', '-c', str(note.resolve())],
                           cwd=work, check=True, stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE)
            for report in work.glob('*.gcov.json.gz'):
                with gzip.open(report, 'rt') as stream:
                    data = json.load(stream)
                for file in data['files']:
                    path = Path(file['file'])
                    if not path.is_absolute():
                        path = Path(data['current_working_directory']) / path
                    try:
                        name = str(path.resolve().relative_to(root))
                    except ValueError:
                        continue
                    if name not in scope:
                        continue
                    for line in file['lines']:
                        n = line['line_number']
                        if n not in scope[name]:
                            continue
                        counts[name][n] = counts[name].get(n, 0) + line['count']
                        for index, branch in enumerate(line.get('branches', [])):
                            key = (n, line.get('function_name', ''), index, branch.get('throw', False))
                            arcs[name][key] = arcs[name].get(key, 0) + branch['count']
                report.unlink()

    rows = []
    for name in sorted(scope):
        lines = counts[name]
        code = (root / name).read_text().splitlines()
        rows.append(dict(file=name, sha256=hashlib.sha256((root/name).read_bytes()).hexdigest(),
                         covered=sum(n > 0 for n in lines.values()), executable=len(lines),
                         uncovered=[dict(line=n, code=code[n-1]) for n,c in sorted(lines.items()) if c==0],
                         arcs_covered=sum(c>0 for k,c in arcs[name].items() if not k[3]),
                         arcs_total=sum(not k[3] for k in arcs[name]),
                         exception_arcs_covered=sum(c>0 for k,c in arcs[name].items() if k[3]),
                         exception_arcs_total=sum(k[3] for k in arcs[name]),
                         uncovered_arcs=[dict(line=k[0], function=k[1], arc=k[2], exception=k[3])
                                         for k,c in arcs[name].items() if c==0]))
    result = dict(files=rows, covered=sum(r['covered'] for r in rows),
                  executable=sum(r['executable'] for r in rows),
                  note='GCC arcs include compiler-generated C++ cleanup/control flow; not source decision coverage.')
    result['percent'] = 100 * result['covered'] / result['executable'] if result['executable'] else 0
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    for row in rows:
        print(f"{row['covered']}/{row['executable']} {row['file']}")
        for miss in row['uncovered']:
            print(f"  MISS {miss['line']}: {miss['code']}")
    print(f"Changed-line coverage: {result['covered']}/{result['executable']} ({result['percent']:.2f}%)")


if __name__ == '__main__':
    main()
