#!/usr/bin/env python3
"""Sweep every published app with the shared gate, and record what it found.

For each app in rules-allowlist.json: take that repository's latest *published*
release, download the source zip attached to it, extract it, and run
rules_gate.py --app <key> --source <tree> --archive <zip>. One row per app in the
table, one JSON report per app.

    python3 sweeps/sweep.py --token /path/to/token --table sweeps/2027-01-02.tsv
    python3 sweeps/sweep.py --token /path/to/token --apps morphe shizuku-next --out /tmp/sweep

Two things this script refuses to do, both learned the hard way:

  * It never uses a cached tag list. The list is rebuilt from the API at the start of
    every run, because a cached list once said "no release" for an app that had
    published that morning, and the sweep reported a clean number for a tree it had
    never opened.
  * If the tag refresh fails for any repository, the run stops and exits 1. A sweep
    on stale data is worse than no sweep: it looks like evidence.

A repository that holds two apps (amaradio-arabic, pyrunner) publishes one app's tree per
release, so the newest release is not always this app's. The sweep walks that repository's
published releases newest first and takes the first whose tree carries the app's
applicationId, which the gate checks and refuses on a mismatch. The table records the tag
that was actually read.

--archive is passed to the gate so its completeness guard runs: the gate compares the
Kotlin/Java file count in the tree against the archive and refuses a short extraction.
Standard library only.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(os.path.dirname(HERE), 'rules_gate.py')
ALLOWLIST = os.path.join(os.path.dirname(HERE), 'rules-allowlist.json')


def api(url, token, accept='application/vnd.github+json'):
    req = urllib.request.Request(url, headers={
        'Authorization': 'token ' + token,
        'Accept': accept,
        'User-Agent': 'app-builds-sweep'})
    with urllib.request.urlopen(req, timeout=120) as fh:
        return fh.read()


def api_json(url, token):
    return json.loads(api(url, token))


def published_releases(repo, token, limit=10):
    """Published releases of one repository, newest first."""
    rels = api_json('https://api.github.com/repos/%s/releases?per_page=50' % repo, token)
    pub = [r for r in rels if not r.get('draft') and r.get('published_at')]
    pub.sort(key=lambda r: r['published_at'], reverse=True)
    return pub[:limit]


def refresh_tags(apps, token):
    """{app key: [release, ...]} rebuilt from the API, newest first. Raises on any failure.

    A repository can hold two apps, so the newest release in it is not necessarily this
    app's. Candidates are kept in order and the sweep walks them until the gate accepts
    the tree's applicationId, rather than guessing or sweeping the wrong app.
    """
    out = {}
    for key, entry in sorted(apps.items()):
        out[key] = published_releases(entry['repo'], token)
    return out


def source_zip(rel, token):
    """(name, bytes) of the release's source zip."""
    zips = [a for a in rel['assets'] if a['name'].lower().endswith('.zip')]
    if not zips:
        return None, None
    zips.sort(key=lambda a: (0 if 'source' in a['name'].lower() else 1, a['name']))
    asset = zips[0]
    return asset['name'], api(asset['url'], token, 'application/octet-stream')


def extract(zip_path, into):
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(into)
    top = [n for n in os.listdir(into) if not n.startswith('__MACOSX')]
    if len(top) == 1 and os.path.isdir(os.path.join(into, top[0])):
        return os.path.join(into, top[0])
    return into


def gate(key, tree, archive, out_json):
    """(state, failed rules, counts, message)."""
    cmd = [sys.executable, GATE, '--app', key, '--source', tree,
           '--archive', archive, '--json', out_json, '--quiet']
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode == 2:
        msg = (proc.stderr or proc.stdout or '').strip().splitlines()
        return 'GATE-ERR', [], {}, msg[0] if msg else 'gate refused the tree'
    if proc.returncode not in (0, 1):
        return 'GATE-ERR', [], {}, 'gate exited %d: %s' % (
            proc.returncode, (proc.stderr or '').strip()[:200])
    rep = json.load(open(out_json, encoding='utf-8'))
    failed = rep.get('failed') or []
    counts = {n: rep['rules'][n]['count'] for n in failed}
    return ('PASS' if not failed else 'FAIL'), failed, counts, ''


def cell(failed, counts):
    return '; '.join('%s(%d)' % (n, counts[n])
                     for n in sorted(failed, key=lambda n: (-counts[n], n)))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--token', default=os.environ.get('GITHUB_TOKEN'),
                    help='path to a file holding a GitHub token, or set GITHUB_TOKEN')
    ap.add_argument('--allowlist', default=ALLOWLIST)
    ap.add_argument('--apps', nargs='*', help='app keys to sweep (default: every app)')
    ap.add_argument('--out', default='/tmp/sweep', help='per-app JSON reports go here')
    ap.add_argument('--table', help='write the sweep table here (TSV)')
    ap.add_argument('--max-report', type=int, default=15)
    args = ap.parse_args(argv)

    token = args.token or ''
    if os.path.exists(token):
        token = open(token, encoding='utf-8').read().strip()
    if not token:
        print('no token: pass --token PATH or set GITHUB_TOKEN', file=sys.stderr)
        return 1

    data = json.load(open(args.allowlist, encoding='utf-8'))
    apps = data.get('apps', data)
    keys = args.apps or sorted(apps)
    unknown = [k for k in keys if k not in apps]
    if unknown:
        print('unknown app key(s): %s' % ', '.join(unknown), file=sys.stderr)
        return 2

    # The tag list is never cached: rebuilt from the API, and a failure stops the run.
    try:
        tags = refresh_tags({k: apps[k] for k in keys}, token)
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
        print('tag refresh failed (%s); refusing to sweep on stale data' % exc, file=sys.stderr)
        return 1

    os.makedirs(args.out, exist_ok=True)
    rows = []
    for key in keys:
        cands = tags[key]
        if not cands:
            print('%-22s NO-RELEASE' % key)
            rows.append((key, '--', 'NO-RELEASE', '', apps[key].get('version', '')))
            continue
        state, failed, counts, msg, tag = 'NO-SOURCE-ZIP', [], {}, 'no source zip in any published release', '--'
        for rel in cands:
            tag = rel['tag_name']
            name, blob = source_zip(rel, token)
            if not blob:
                continue
            tmp = tempfile.mkdtemp(prefix='sweep-')
            try:
                zip_path = os.path.join(tmp, name)
                with open(zip_path, 'wb') as fh:
                    fh.write(blob)
                tree = extract(zip_path, os.path.join(tmp, 'tree'))
                out_json = os.path.join(args.out, '%s.json' % key)
                state, failed, counts, msg = gate(key, tree, zip_path, out_json)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            # the repository holds another app's tree in this release: walk back to this app's
            if state == 'GATE-ERR' and 'wrong source tree' in msg:
                continue
            break
        line = '%-22s %-8s %-26s %s' % (key, state, tag, cell(failed, counts) or msg)
        print(line.rstrip())
        rows.append((key, tag, state, cell(failed, counts) or msg, apps[key].get('version', '')))

    if args.table:
        header = ('app', 'published_tag', 'sweep', 'failed_rules(count)', 'allowlist_version')
        with open(args.table, 'w', encoding='utf-8') as fh:
            fh.write('\t'.join(header) + '\n')
            for row in sorted(rows):
                fh.write('\t'.join(row) + '\n')
        print('\ntable written: %s' % args.table)

    passed = [r for r in rows if r[2] == 'PASS']
    print('\n%d apps, %d PASS, %d FAIL, %d not swept'
          % (len(rows), len(passed), sum(1 for r in rows if r[2] == 'FAIL'),
             sum(1 for r in rows if r[2] not in ('PASS', 'FAIL'))))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
