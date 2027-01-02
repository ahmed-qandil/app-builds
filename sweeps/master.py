#!/usr/bin/env python3
"""One run, every app, both published artifacts, one list of everything wrong with each app.

    python3 sweeps/master.py --token /path/to/token --apps carrierims netforce --out /tmp/master

For each app it takes the latest published release, downloads the source zip and the APK,
extracts the source, and checks both artifacts:

  source   rules_gate.py --source <tree> --archive <zip> --tag-commit <tag commit>  (every rule)
  apk      the APK side of the same gate, plus the artifact checks below

Nothing is reported as a pass unless it was checked. A rule that needs the running app (a banner
style, a long-press, a spoken label the user hears) is listed per app under "not checkable without
the device", so the list is honest about its own edges.

The tag list is rebuilt from the API at the start of every run and the run stops if that fails:
a sweep on a cached list once dropped an app that had published that morning and still reported a
clean number.

Writes <out>/<app>.json (the findings) and prints one block per app.
Standard library only; aapt2 is used for the APK manifest and badging.
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLING = os.path.dirname(HERE)
GATE = os.path.join(TOOLING, 'rules_gate.py')
ALLOWLIST = os.path.join(TOOLING, 'rules-allowlist.json')
AAPT2 = os.environ.get('AAPT2', '/tmp/aapt2bin/aapt2')

sys.path.insert(0, TOOLING)
import rules_gate as gate  # noqa: E402  (the gate's own APK readers, reused rather than re-written)

# Checks that exist in the gate but only on the source side, or not at all yet. Listed per app so
# nobody reads the block as "everything is fine".
NOT_ON_ARTIFACT = [
    'About / developer / disclaimers removed',
    'bug reporting and help entry points removed',
    'Appearance controls removed',
    'removed features gone from the code',
    'no hand-off to external apps',
    'incoming call shown as a heads-up banner',
    'lists: one focus per item, extras on long-press, numbering from 1',
    'reordering kept (نقل)',
    'settings: one item each with a spoken name and value',
    'every label translated, heard as Arabic by a screen reader',
    'no core feature cut',
    'unreachable activity / screen / preference / menu item',
    'resource nothing reads',
]


def api(url, token, accept='application/vnd.github+json'):
    req = urllib.request.Request(url, headers={
        'Authorization': 'token ' + token, 'Accept': accept, 'User-Agent': 'master'})
    return urllib.request.urlopen(req, timeout=300).read()


def api_json(url, token):
    return json.loads(api(url, token))


def tag_commit(repo, tag, token):
    ref = api_json('https://api.github.com/repos/%s/git/ref/tags/%s' % (repo, tag), token)
    sha, typ = ref['object']['sha'], ref['object']['type']
    if typ == 'tag':
        sha = api_json('https://api.github.com/repos/%s/git/tags/%s' % (repo, sha), token)['object']['sha']
    return sha


def published(repo, token):
    rels = api_json('https://api.github.com/repos/%s/releases?per_page=50' % repo, token)
    pub = [r for r in rels if not r.get('draft') and r.get('published_at')]
    pub.sort(key=lambda r: r['published_at'], reverse=True)
    return pub


def asset(rel, suffix, prefer=None):
    cands = [a for a in rel['assets'] if a['name'].lower().endswith(suffix)]
    if prefer:
        cands.sort(key=lambda a: (0 if prefer in a['name'].lower() else 1, a['name']))
    return cands[0] if cands else None


def badging(apk):
    out = subprocess.run([AAPT2, 'dump', 'badging', apk], capture_output=True, text=True).stdout
    first = next((l for l in out.splitlines() if l.startswith('package:')), '')
    meta = dict()
    for k, v in (m.split('=', 1) for m in first.replace("'", '').split() if '=' in m):
        meta[k] = v
    m = re.search(r"(?:min)?[sS]dkVersion:'(\d+)'", out)
    meta['minSdk'] = m.group(1) if m else '?'
    m = re.search(r"targetSdkVersion:'(\d+)'", out)
    meta['targetSdk'] = m.group(1) if m else '?'
    m = re.search(r"native-code: (.*)$", out, re.M)
    meta['abis'] = m.group(1).replace("'", '').split() if m else []
    return meta


def source_components(tree):
    """{name: tag} for every component the source manifest declares, main manifest first."""
    import xml.etree.ElementTree as ET
    A = '{http://schemas.android.com/apk/res/android}'
    out = {}
    for path in ('app/src/main/AndroidManifest.xml', 'AndroidManifest.xml'):
        full = os.path.join(tree, path)
        if not os.path.exists(full):
            continue
        try:
            root = ET.parse(full).getroot()
        except ET.ParseError:
            continue
        for tag in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
            for el in root.iter(tag):
                nm = el.get(A + 'name')
                if nm:
                    out[nm] = tag
        break
    return out


def source_string_names(tree):
    """Every resource name the source defines in res/values*/ — strings, plurals, arrays."""
    import xml.etree.ElementTree as ET
    names = set()
    for root, dirs, files in os.walk(tree):
        if os.sep + 'res' + os.sep not in root + os.sep:
            continue
        if not os.path.basename(root).startswith('values'):
            continue
        for f in files:
            if not f.endswith('.xml'):
                continue
            try:
                doc = ET.parse(os.path.join(root, f)).getroot()
            except ET.ParseError:
                continue
            for el in doc:
                nm = el.get('name')
                if nm and el.tag in ('string', 'plurals', 'string-array'):
                    names.add(nm)
    return names


def apk_string_names(apk):
    out = subprocess.run([AAPT2, 'dump', 'resources', apk], capture_output=True, text=True).stdout
    import re
    return {m.group(1) for m in re.finditer(
        r'resource 0x[0-9a-f]+ (?:string|plurals|array)/([A-Za-z0-9_.]+)', out)}


def dex_strings(apk):
    """The string pool of every classes*.dex, as one set."""
    import re
    seen = set()
    with zipfile.ZipFile(apk) as zf:
        for name in zf.namelist():
            if not re.match(r'classes\d*\.dex$', name):
                continue
            data = zf.read(name)
            # dex strings are MUTF-8 in a string table; a plain scan finds every ASCII literal
            for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
                seen.add(m.group(0).decode('ascii', 'replace'))
    return seen


TRACKER_PREFIXES = ('com/google/firebase', 'com/google/android/gms/analytics', 'com/crashlytics',
                    'io/sentry', 'org/glitchtip', 'com/appsflyer', 'com/adjust', 'com/amplitude',
                    'com/mixpanel', 'com/onesignal', 'com/flurry')
URL_RX = re.compile(r'^https?://')


def apk_checks(apk, tree, meta):
    """Findings that only the artifact can answer."""
    findings = []
    dex = dex_strings(apk)
    comps = gate.apk_components(apk, AAPT2) or {}

    # permissions: what is declared, and whether anything asks for notifications at runtime
    declared = sorted({n for n in comps} if False else set())
    perm = subprocess.run([AAPT2, 'dump', 'permissions', apk], capture_output=True, text=True).stdout
    import re
    perms = sorted({m.group(1) for m in re.finditer(r"uses-permission: name='([^']+)'", perm)})
    if any('POST_NOTIFICATIONS' in p for p in perms):
        asks = any('POST_NOTIFICATIONS' in s for s in dex)
        findings.append({'check': 'notification', 'severity': 'info',
                         'message': 'declares POST_NOTIFICATIONS; %s in the dex'
                                    % ('referenced' if asks else 'never referenced by name')})

    # 32 and 64 bit
    abis = meta.get('abis') or []
    if abis and not ('arm64-v8a' in abis and ('armeabi-v7a' in abis or 'armeabi' in abis)):
        findings.append({'check': 'abis', 'severity': 'defect',
                         'message': 'native code for %s only; a 64-bit-only or 32-bit-only APK '
                                    'leaves part of his phones unsupported' % ', '.join(abis)})

    # minSdk
    try:
        if int(meta.get('minSdk', '0')) > 26:
            findings.append({'check': 'minSdk', 'severity': 'defect',
                             'message': 'minSdk %s; Android 8 (26) is the floor' % meta['minSdk']})
    except ValueError:
        pass

    # android.util.Log and Signature references are not reported here: every app carries them
    # through its libraries, and the source rules (logs, sigcheck) are the authority because they
    # read the app's own code. URLs are the links rule's business, where the allowlist lives.

    # tracker SDKs
    hits = sorted({p for p in TRACKER_PREFIXES
                   for s in dex if ('L' + p + '/') in s or ('L' + p + ';') in s})
    if hits:
        findings.append({'check': 'trackers_apk', 'severity': 'info',
                         'message': 'tracker class names appear in the dex: %s (a privacy tool can '
                                    'carry these as detection data, so this needs a call graph '
                                    'before it is a finding)' % ', '.join(hits)})



    # the APK against the source it claims to come from
    src_comps = source_components(tree)
    if src_comps:
        short = lambda n: n.split('.')[-1]
        apk_names = {short(n) for n in comps}
        src_names = {short(n) for n in src_comps}
        missing = sorted(src_names - apk_names)
        extra = sorted(apk_names - src_names)
        if missing:
            findings.append({'check': 'apk_vs_source', 'severity': 'defect',
                             'message': 'declared in the source manifest, absent from the APK: '
                                        + ', '.join(missing)})
    src_strings = source_string_names(tree)
    apk_strings = apk_string_names(apk)
    if src_strings:
        missing = sorted(src_strings - apk_strings)
        shrunk = any(re.search(r'(isShrinkResources|shrinkResources)\s*=?\s*true', open(
            os.path.join(root, p), encoding='utf-8', errors='replace').read())
            for p in ('app/build.gradle', 'app/build.gradle.kts', 'build.gradle', 'build.gradle.kts')
            if os.path.exists(os.path.join(root, p))) if (root := tree) else False
        if missing:
            findings.append({'check': 'apk_vs_source', 'severity': 'info',
                             'message': '%d string name(s) defined in the source, not in the APK%s: %s'
                                        % (len(missing),
                                           ' (the build shrinks resources, so unused strings are '
                                           'dropped by design)' if shrunk else '',
                                           ', '.join(missing[:8])
                                           + (' …' if len(missing) > 8 else ''))})
    return findings


def run_app(key, entry, rel, token, out_dir):
    repo = entry['repo']
    tag = rel['tag_name']
    findings = []
    meta = {}

    z = asset(rel, '.zip', prefer='source')
    a = asset(rel, '.apk')
    if not z or not a:
        return {'app': key, 'tag': tag, 'error': 'the release carries no source zip or no APK'}

    tmp = tempfile.mkdtemp(prefix='master-')
    try:
        zip_path = os.path.join(tmp, z['name'])
        apk_path = os.path.join(tmp, a['name'])
        open(zip_path, 'wb').write(api(z['url'], token, 'application/octet-stream'))
        open(apk_path, 'wb').write(api(a['url'], token, 'application/octet-stream'))
        tree = os.path.join(tmp, 'tree')
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(tree)
        tops = [n for n in os.listdir(tree) if not n.startswith('__MACOSX')]
        if len(tops) == 1 and os.path.isdir(os.path.join(tree, tops[0])):
            tree = os.path.join(tree, tops[0])

        sha_apk = hashlib.sha256(open(apk_path, 'rb').read()).hexdigest()
        sha_zip = hashlib.sha256(open(zip_path, 'rb').read()).hexdigest()
        commit = tag_commit(repo, tag, token)
        comment = gate.zip_commit(zip_path)

        claims = os.path.join(tree, 'ci', 'CLAIMS.json')
        report = os.path.join(out_dir, '%s.json' % key)
        cmd = [sys.executable, GATE, '--app', key, '--source', tree, '--apk', apk_path,
               '--aapt2', AAPT2, '--archive', zip_path, '--tag-commit', commit,
               '--allowlist', ALLOWLIST, '--json', report, '--quiet', '--max-report', '200']
        if os.path.exists(claims):
            cmd += ['--claims', claims]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode == 2:
            return {'app': key, 'tag': tag, 'error': (proc.stderr or '').strip()[:400]}
        rep = json.load(open(report, encoding='utf-8'))

        meta = badging(apk_path)
        for rule, data in rep['rules'].items():
            if data['status'] != 'fail':
                continue
            for path, line, msg in data['violations']:
                findings.append({'check': rule, 'severity': 'defect',
                                 'where': '%s:%d' % (path, line) if line else path,
                                 'message': msg})
        findings.extend(apk_checks(apk_path, tree, meta))
        return {
            'app': key, 'tag': tag, 'repo': repo,
            'apk': {'name': a['name'], 'bytes': a['size'], 'sha256': sha_apk},
            'source': {'name': z['name'], 'bytes': z['size'], 'sha256': sha_zip,
                       'zip_commit': comment, 'tag_commit': commit,
                       'commit_matches': (comment or '') == commit},
            'version': {'code': meta.get('versionCode'), 'name': meta.get('versionName'),
                        'minSdk': meta.get('minSdk'), 'targetSdk': meta.get('targetSdk'),
                        'abis': meta.get('abis')},
            'failed_rules': rep.get('failed') or [],
            'findings': findings,
            'not_checkable': NOT_ON_ARTIFACT,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def render(res):
    if 'error' in res:
        return '## %s %s\n  could not be checked: %s\n' % (res['app'], res['tag'], res['error'])
    lines = []
    src = res['source']
    lines.append('## %s %s' % (res['app'], res['tag']))
    lines.append('  APK %s, %s bytes, sha256 %s' % (res['apk']['name'], res['apk']['bytes'],
                                                    res['apk']['sha256'][:16] + '…'))
    built = src['zip_commit'] or 'no git-archive comment'
    lines.append('  source %s, %s bytes, built from %s; tag names %s -> %s'
                 % (src['name'], src['bytes'],
                    built if built.startswith('no ') else built[:12],
                    (src['tag_commit'] or '?')[:12],
                    'MATCH' if src['commit_matches'] else 'DIFFERENT'))
    lines.append('  version %s / %s, minSdk %s, targetSdk %s, abis %s'
                 % (res['version']['code'], res['version']['name'], res['version']['minSdk'],
                    res['version']['targetSdk'], ', '.join(res['version']['abis']) or 'none'))
    by_check = {}
    for f in res['findings']:
        by_check.setdefault(f['check'], []).append(f)
    lines.append('  %d finding(s) across %d check(s): %s'
                 % (len(res['findings']), len(by_check), ', '.join(sorted(by_check)) or 'none'))
    for check in sorted(by_check):
        items = by_check[check]
        lines.append('  - %s (%d)' % (check, len(items)))
        for f in items[:8]:
            lines.append('      %s%s' % (f['message'], (' [%s]' % f['where']) if f.get('where') else ''))
        if len(items) > 8:
            lines.append('      ... and %d more' % (len(items) - 8))
    lines.append('  not checkable without the device: ' + '; '.join(res['not_checkable']))
    return '\n'.join(lines) + '\n'


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--token', default=os.environ.get('GITHUB_TOKEN'))
    ap.add_argument('--apps', nargs='*')
    ap.add_argument('--out', default='/tmp/master')
    ap.add_argument('--json-out')
    args = ap.parse_args(argv)
    token = args.token or ''
    if os.path.exists(token):
        token = open(token, encoding='utf-8').read().strip()
    if not token:
        print('no token: pass --token PATH or set GITHUB_TOKEN', file=sys.stderr)
        return 1
    apps = json.load(open(ALLOWLIST, encoding='utf-8'))['apps']
    keys = args.apps or sorted(apps)
    os.makedirs(args.out, exist_ok=True)

    # tag list rebuilt from the API every run; a failure stops the run
    try:
        rels = {k: published(apps[k]['repo'], token) for k in keys}
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as exc:
        print('tag refresh failed (%s); refusing to run on stale data' % exc, file=sys.stderr)
        return 1

    results = []
    for key in keys:
        cands = rels.get(key) or []
        if not cands:
            print('## %s\n  no published release\n' % key)
            results.append({'app': key, 'tag': '--', 'error': 'no published release'})
            continue
        # a repository can hold two apps: walk back until the tree is this app's
        res = None
        for rel in cands[:10]:
            res = run_app(key, apps[key], rel, token, args.out)
            if 'error' in res and 'wrong source tree' in res['error']:
                continue
            break
        print(render(res))
        results.append(res)
    if args.json_out:
        json.dump(results, open(args.json_out, 'w'), indent=1)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
