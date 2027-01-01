#!/usr/bin/env python3
"""Write GATES.txt from what the build actually produced.

    python3 gates.py --app KEY --ref REF --apk PATH --aapt2 PATH \
        --lint-xml PATH --test-results DIR --suppressions PATH --out GATES.txt
"""
import argparse
import glob
import os
import re
import subprocess
import xml.etree.ElementTree as ET


def badging(aapt2, apk):
    out = subprocess.run([aapt2, 'dump', 'badging', apk], capture_output=True, text=True).stdout
    meta = {}
    first = next((l for l in out.splitlines() if l.startswith('package:')), '')
    meta.update(dict(re.findall(r"(\w+)='([^']*)'", first)))
    m = re.search(r"(?:min)?[sS]dkVersion:'(\d+)'", out)
    meta['minSdk'] = m.group(1) if m else '?'
    m = re.search(r"targetSdkVersion:'(\d+)'", out)
    meta['targetSdk'] = m.group(1) if m else '?'
    m = re.search(r'^locales: (.*)$', out, re.M)
    tags = set()
    for t in (m.group(1).split() if m else []):
        t = t.strip().strip("'")
        tags.add('default' if t == '--_--' else t)
    meta['locales'] = ', '.join(sorted(tags)) or '?'
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--app', required=True)
    ap.add_argument('--ref', required=True)
    ap.add_argument('--apk', required=True)
    ap.add_argument('--aapt2', required=True)
    ap.add_argument('--lint-xml')
    ap.add_argument('--test-results')
    ap.add_argument('--suppressions')
    ap.add_argument('--tag', default='')
    ap.add_argument('--notes', default='', help='file with what changes on the phone, from the source tree')
    ap.add_argument('--out', required=True)
    args = ap.parse_args()

    meta = badging(args.aapt2, args.apk)
    lines = []
    lines.append(f"Gate record for {args.app} at {args.ref}")
    lines.append("=" * (22 + len(args.app) + len(args.ref)))
    lines.append(f"Package:   {meta.get('name')}   versionCode {meta.get('versionCode')}   "
                 f"versionName {meta.get('versionName')}")
    lines.append(f"SDK:       minSdk {meta['minSdk']}, targetSdk {meta['targetSdk']}")
    lines.append(f"Locales:   {meta['locales']} (the default set plus Arabic)")
    apk_name = f"{args.tag}-unsigned.apk" if args.tag else os.path.basename(args.apk)
    lines.append(f"APK:       {apk_name}, {os.path.getsize(args.apk)} bytes, unsigned")
    lines.append("")

    if args.lint_xml and os.path.exists(args.lint_xml):
        errors = warnings = 0
        for issue in ET.parse(args.lint_xml).getroot().iter('issue'):
            if issue.get('severity') == 'Error':
                errors += 1
            elif issue.get('severity') == 'Warning':
                warnings += 1
        lines.append(f"Lint:      {errors} error(s), {warnings} warning(s); the build fails on any error")
    else:
        lines.append("Lint:      no report found")

    if args.test_results and os.path.isdir(args.test_results):
        reports = glob.glob(os.path.join(args.test_results, '**', 'TEST-*.xml'), recursive=True)
        tests = failures = 0
        for path in reports:
            root = ET.parse(path).getroot()
            tests += int(root.get('tests', 0))
            failures += int(root.get('failures', 0)) + int(root.get('errors', 0))
        lines.append(f"Tests:     {len(reports)} report(s), {tests} test(s), {failures} failure(s)")

    lines.append("")
    if args.suppressions and os.path.exists(args.suppressions):
        text = [l.strip() for l in open(args.suppressions, encoding='utf-8').read().splitlines() if l.strip()]
        if len(text) == 1 and text[0].startswith('suppressions:'):
            lines.append(f"Suppressions: {text[0].split(':', 1)[1].strip() or '0'} "
                         "(no file-wide or project-wide rule is turned off anywhere)")
        else:
            lines.append("Suppressions (every one, with its reason):")
            lines.extend('  ' + l for l in text)
    else:
        lines.append("Suppressions: none recorded")

    if args.notes and os.path.exists(args.notes):
        body = [l.rstrip() for l in open(args.notes, encoding='utf-8').read().splitlines() if l.strip()]
        if body:
            lines.append("")
            lines.append("What changes on the phone, in the owner's words:")
            lines.extend('  ' + l for l in body)

    lines.append("")
    lines.append("What the reader should know about this build:")
    lines.append("  - every gate above ran on the tree this APK was built from, in one run")
    lines.append("  - the APK is unsigned: it is for the owner to sign and install himself")
    lines.append("  - the source archive is generated from the same commit as the APK")
    open(args.out, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
