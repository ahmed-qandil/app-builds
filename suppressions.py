#!/usr/bin/env python3
"""Inventory every lint or compiler suppression in a source tree.

A suppression is a promise that a finding is not a problem. This lists each one
with its file, line, rule and the comment above it, so the promise can be read
in GATES.txt instead of being buried in the code.

    python3 suppressions.py <source tree> [--json out.json]

Exit status is 0 even when suppressions exist: the inventory is a record, not a
gate. What the gate refuses is a suppression that is not method- or line-scoped,
which is reported as a problem and exits 1.
"""
import json
import os
import re
import sys

PATTERN = re.compile(r'@SuppressLint\(|@Suppress\(|@SuppressWarnings\(')
SCOPE_BAD = re.compile(r'^\s*@(file|file:|SuppressWarnings\("ALL"|SuppressLint\("all")')
EXTS = ('.java', '.kt', '.kts')


def comment_above(lines, idx):
    """The closest comment line directly above, which carries the reason."""
    j = idx - 1
    while j >= 0 and not lines[j].strip():
        j -= 1
    if j >= 0:
        text = lines[j].strip()
        if text.startswith('//') or text.startswith('*') or text.startswith('/*'):
            return text.lstrip('/* ').strip()
    return ''


def main():
    root = sys.argv[1]
    out = None
    if '--json' in sys.argv:
        out = sys.argv[sys.argv.index('--json') + 1]
    found = []
    bad = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ('.git', 'build', '.gradle', '.kotlin')]
        for name in files:
            if not name.endswith(EXTS):
                continue
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root)
            try:
                lines = open(path, encoding='utf-8', errors='ignore').read().split('\n')
            except OSError:
                continue
            for i, line in enumerate(lines):
                if not PATTERN.search(line):
                    continue
                rule = line.strip()
                if SCOPE_BAD.match(line):
                    bad.append((rel, i + 1, rule))
                found.append({
                    'file': rel,
                    'line': i + 1,
                    'suppression': rule[:160],
                    'why': comment_above(lines, i)[:200],
                })
    print(f"suppressions: {len(found)}")
    for s in found:
        print(f"  {s['file']}:{s['line']}  {s['suppression']}")
        if s['why']:
            print(f"      why: {s['why']}")
    if bad:
        print()
        print("NOT SCOPED TO A METHOD OR LINE:")
        for rel, line, rule in bad:
            print(f"  {rel}:{line}  {rule}")
    if out:
        json.dump({'count': len(found), 'suppressions': found}, open(out, 'w'), indent=1)
    if bad:
        sys.exit(1)


if __name__ == '__main__':
    main()
