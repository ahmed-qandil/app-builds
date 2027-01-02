#!/usr/bin/env python3
"""Publish a build straight to the private app repository's release.

No git commit, no intermediate repository: the assets go from the runner to the
release through the API.

    python3 publish_release.py --repo owner/name --tag v1.2-ar3 --token T \
        --apk path/app-release-unsigned.apk --source-dir src \
        --log-dir . --suppressions suppressions.txt

Two things this refuses to do, both learned on 2027-01-02:

  * It will not publish a source zip that is not the commit the tag names. The zip is a git
    archive of HEAD, so the tag is created at HEAD first (or refused when it already exists at
    another commit), and the release names that commit as its target. Before this, the workflow
    took a branch as the ref and a tag as the release name, and GitHub created the tag at the
    default branch head - so the source beside the build was a commit the tag did not name.
  * It will not publish a release whose change list makes a claim it cannot satisfy on the
    artifact. When the source tree carries ci/CLAIMS.json, the gate runs against the APK and the
    zip before anything is uploaded, and any failed or unverifiable claim stops the release.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request


def api(method, path, token, data=None, ctype='application/json'):
    req = urllib.request.Request(
        f'https://api.github.com{path}', data=data, method=method,
        headers={'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json',
                 'Content-Type': ctype},
    )
    with urllib.request.urlopen(req) as r:
        body = r.read()
        return json.loads(body) if body else {}


def upload(repo, release_id, token, path, name):
    with open(path, 'rb') as f:
        data = f.read()
    req = urllib.request.Request(
        f'https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?name={name}',
        data=data, method='POST',
        headers={'Authorization': f'Bearer {token}',
                 'Content-Type': 'application/octet-stream'},
    )
    try:
        with urllib.request.urlopen(req) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        sys.stderr.write(f'upload of {name} failed: {e.code}\n{e.read().decode()}\n')
        raise


def tag_decision(head_sha, tag_sha):
    """What to do about the release tag, given the commit the build came from.

    'ok'      the tag already points at this commit
    'create'  the tag does not exist yet; create it at this commit
    'refuse'  the tag points at another commit: publishing would put a source zip beside a tag
              that does not name it, which is the defect this whole check exists for
    """
    if tag_sha is None:
        return 'create'
    if tag_sha.lower() == head_sha.lower():
        return 'ok'
    return 'refuse'


def removal_phrases(text):
    """The words a release note uses when it says something was taken away."""
    words = ('اتشال', 'اتشعر', 'اتحذف', 'removed', 'deleted', 'no longer', 'بقى من غير')
    low = (text or '').lower()
    return [w for w in words if w in low]


def notes_claims_coupling(notes_text, claim_ids):
    """Both directions: every claim is in the notes, and a removal sentence has a claim."""
    problems = []
    text = notes_text or ''
    for cid in claim_ids:
        if '[claim:%s]' % cid not in text:
            problems.append('claim %s is not named in the notes as [claim:%s]' % (cid, cid))
    phrases = removal_phrases(text)
    if phrases and not claim_ids:
        problems.append('the notes say something was removed (%s) but there is no claim behind it'
                        % ', '.join(phrases))
    return problems


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def asset_names(tag, app_name=None, apk_override=None, src_override=None):
    """The names the two files carry on the release.

    Every app's assets carry the app name and the tag, so a download says what it
    is: <app>-<tag>-unsigned.apk and <app>-<tag>-source.zip. The app name comes from
    the app key the build already resolved, which is lowercase and hyphenated, so it
    needs no further shaping. When no app name is known the old version-only name is
    kept, and a recipe may still name either file outright for an app that has to
    differ (a build that ships one APK per ABI, say).
    """
    stem = tag
    slug = ''.join(c for c in (app_name or '').strip().lower() if c.isalnum() or c in '-._')
    def named(override, default):
        return override.replace('{tag}', stem) if override else default
    apk = named(apk_override, f'{slug}-{stem}-unsigned.apk' if slug else f'{stem}-unsigned.apk')
    src = named(src_override, f'{slug}-{stem}-source.zip' if slug else f'{stem}-source.zip')
    return apk, src


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', required=True)
    ap.add_argument('--tag', required=True)
    ap.add_argument('--token', required=True)
    ap.add_argument('--apk', required=True)
    ap.add_argument('--source-dir', required=True)
    ap.add_argument('--log-dir', required=True)
    ap.add_argument('--suppressions', required=True)
    ap.add_argument('--name', default=None, help='release title')
    ap.add_argument('--app-name', default=None,
                    help='app key, used to put the app name in the asset names')
    ap.add_argument('--apk-asset-name', default=None, help='override the APK asset name')
    ap.add_argument('--source-asset-name', default=None, help='override the source asset name')
    ap.add_argument('--app', default=None, help='allowlist key, for the claims check')
    ap.add_argument('--aapt2', default=None, help='aapt2 path, for the claims check')
    ap.add_argument('--claims', default=None, help='ci/CLAIMS.json from the source tree')
    ap.add_argument('--notes', default=None, help='the release notes file the claims must match')
    ap.add_argument('--allowlist', default='rules-allowlist.json')
    ap.add_argument('--tag-commit', default=None,
                    help='override the commit the tag points at (default: HEAD of --source-dir)')
    args = ap.parse_args()

    stem = args.tag
    work = os.path.join(args.log_dir, 'release-assets')
    os.makedirs(work, exist_ok=True)

    apk_name, src_name = asset_names(stem, args.app_name,
                                     args.apk_asset_name, args.source_asset_name)
    src_path = os.path.join(work, src_name)

    # The commit the build came from. The zip is a git archive of it, so the tag has to name it.
    head = subprocess.run(['git', '-C', args.source_dir, 'rev-parse', 'HEAD'],
                          capture_output=True, text=True, check=True).stdout.strip()
    tag_sha = None
    try:
        ref = api('GET', f"/repos/{args.repo}/git/ref/tags/{args.tag}", args.token)
        tag_sha = ref['object']['sha']
        if ref['object'].get('type') == 'tag':
            tag_sha = api('GET', f"/repos/{args.repo}/git/tags/{tag_sha}",
                          args.token)['object']['sha']
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    decision = tag_decision(head, tag_sha)
    if decision == 'refuse':
        sys.exit(f'{args.repo}: tag {args.tag} already points at {tag_sha}, but this build came '
                 f'from {head}. Publishing would put a source zip beside a tag that does not name '
                 f'it. Tag the built commit and rebuild, or publish under a new tag.')
    if decision == 'create':
        api('POST', f'/repos/{args.repo}/git/refs', args.token,
            json.dumps({'ref': f'refs/tags/{args.tag}', 'sha': head}).encode())
        print(f'tag {args.tag} created at {head}')

    subprocess.run(['git', '-C', args.source_dir, 'archive', '--format=zip',
                    f'--prefix={stem}/', '-o', src_path, 'HEAD'], check=True)

    # The claims check runs on the bytes about to be published: the APK and the zip just written.
    if args.claims:
        if not os.path.exists(args.claims):
            sys.exit(f'--claims names {args.claims}, which does not exist')
        claims = json.load(open(args.claims, encoding='utf-8'))
        if args.notes and os.path.exists(args.notes):
            problems = notes_claims_coupling(
                open(args.notes, encoding='utf-8').read(),
                [c['id'] for c in claims.get('claims', [])])
            if problems:
                sys.exit('the notes and the claims disagree:\n  ' + '\n  '.join(problems))
        cmd = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                            'rules_gate.py'),
               '--app', args.app or '', '--source', args.source_dir, '--apk', args.apk,
               '--archive', src_path, '--claims', args.claims,
               '--tag-commit', args.tag_commit or head,
               '--allowlist', args.allowlist, '--json', os.path.join(work, 'claims-report.json')]
        if args.aapt2:
            cmd += ['--aapt2', args.aapt2]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        print(proc.stdout[-4000:])
        if proc.returncode != 0:
            sys.exit('the release did not publish: a change-list claim could not be satisfied '
                     'on the artifact')

    files = [(args.apk, apk_name), (src_path, src_name),
             (args.suppressions, 'SUPPRESSIONS.txt')]
    sums = ''.join(f'{sha256(p)}  {n}\n' for p, n in files)
    gates = os.path.join(args.log_dir, 'GATES.txt')
    if os.path.exists(gates):
        files.append((gates, 'GATES.txt'))
        sums += f'{sha256(gates)}  GATES.txt\n'
    sums_path = os.path.join(work, 'SHA256SUMS.txt')
    open(sums_path, 'w').write(sums)
    files.append((sums_path, 'SHA256SUMS.txt'))

    releases = api('GET', f'/repos/{args.repo}/releases?per_page=100', args.token)
    release = next((r for r in releases if r['tag_name'] == args.tag), None)
    if release is not None and not release['draft']:
        sys.exit(f"{args.repo} already has a published release {args.tag}; "
                 "a published release is never rewritten. Use a new tag.")
    if release is None:
        # Draft first: a failed upload leaves nothing visible on the releases page.
        release = api('POST', f'/repos/{args.repo}/releases', args.token,
                      json.dumps({'tag_name': args.tag, 'name': args.name or args.tag,
                                  'target_commitish': head, 'draft': True}).encode())
    for path, name in files:
        upload(args.repo, release['id'], args.token, path, name)
        print(f'uploaded {name}')
    if release['draft']:
        release = api('PATCH', f"/repos/{args.repo}/releases/{release['id']}", args.token,
                      json.dumps({'draft': False}).encode())
    print(f"release: {release['html_url']}")


if __name__ == '__main__':
    main()
