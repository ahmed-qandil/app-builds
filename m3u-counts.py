#!/usr/bin/env python3
"""Counts for the M3U Player pipeline: lint findings and unit test results."""
import glob
import sys
import xml.etree.ElementTree as ET


def lint(path):
    root = ET.parse(path).getroot()
    sev = {}
    for issue in root.findall('issue'):
        key = issue.get('severity')
        sev[key] = sev.get(key, 0) + 1
    errors = sev.get('Fatal', 0) + sev.get('Error', 0)
    print("lint issues: %d %s" % (sum(sev.values()), sev))
    print("LINT_ERRORS=%d" % errors)
    return 1 if errors else 0


def tests(pattern):
    total = failures = errors = skipped = 0
    files = glob.glob(pattern)
    for path in files:
        root = ET.parse(path).getroot()
        total += int(root.get('tests', 0))
        failures += int(root.get('failures', 0))
        errors += int(root.get('errors', 0))
        skipped += int(root.get('skipped', 0))
    print("test result files: %d" % len(files))
    print("TESTS=%d FAILURES=%d ERRORS=%d SKIPPED=%d" % (total, failures, errors, skipped))
    return 1 if (failures or errors or total == 0) else 0


if __name__ == '__main__':
    mode = sys.argv[1]
    sys.exit(lint(sys.argv[2]) if mode == 'lint' else tests(sys.argv[2]))
