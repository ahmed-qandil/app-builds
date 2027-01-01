#!/usr/bin/env python3
"""Mechanical checks before a build spends a cycle: every project import points at a file
that exists, and every string or plural the code asks for is defined.

    python3 symbols.py --source /path/to/tree

Exit 1 on anything unresolved. A nested class (ViewModel.Filter) resolves to its outer
file, so an import whose last part starts uppercase is matched against file names.
"""
import argparse
import glob
import os
import re
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--source', required=True)
    args = ap.parse_args()
    root = args.source

    kt = [f for f in glob.glob(os.path.join(root, '**', '*.kt'), recursive=True)
          if os.sep + 'build' + os.sep not in f]
    names = {os.path.basename(f)[:-3] for f in kt}
    problems = []

    for f in kt:
        text = open(f, encoding='utf-8').read()
        for imp in re.findall(r'^import ([\w.]+)$', text, re.M):
            last = imp.rsplit('.', 1)[-1]
            if not last[:1].isupper():
                continue
            outer = imp.rsplit('.', 2)[-2] if imp.count('.') > 1 else ''
            if last not in names and outer not in names:
                problems.append(f'{f}: import {imp} points at no file in the tree')

    default = os.path.join(root, 'app', 'src', 'main', 'res', 'values', 'strings.xml')
    strings, plurals = set(), set()
    if os.path.exists(default):
        text = open(default, encoding='utf-8').read()
        strings = set(re.findall(r'<string name="([^"]+)"', text))
        plurals = set(re.findall(r'<plurals name="([^"]+)"', text))
        for f in kt + glob.glob(os.path.join(root, 'app', 'src', 'main', 'res', '**', '*.xml'), recursive=True):
            body = open(f, encoding='utf-8').read()
            for kind, name in re.findall(r'R\.(string|plurals)\.(\w+)', body):
                if name not in (strings if kind == 'string' else plurals):
                    problems.append(f'{f}: {kind}/{name} is not defined')
            for name in re.findall(r'@string/(\w+)', body):
                if name not in strings:
                    problems.append(f'{f}: @string/{name} is not defined')

    print(f'{len(kt)} kotlin files, {len(strings)} strings, {len(plurals)} plurals')
    if problems:
        for p in problems:
            print('PROBLEM', p)
        sys.exit(1)
    print('every project import and every string reference resolves')


if __name__ == '__main__':
    main()
