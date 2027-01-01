#!/usr/bin/env python3
"""Publish a build straight to the private app repository's release.

No git commit, no intermediate repository: the assets go from the runner to the
release through the API.

    python3 publish_release.py --repo owner/name --tag v1.2-ar3 --token T \
        --apk path/app-release-unsigned.apk --source-dir src \
        --log-dir . --suppressions suppressions.txt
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


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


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
    args = ap.parse_args()

    stem = args.tag
    work = os.path.join(args.log_dir, 'release-assets')
    os.makedirs(work, exist_ok=True)

    apk_name = f'{stem}-unsigned.apk'
    src_name = f'{stem}-source.zip'
    src_path = os.path.join(work, src_name)
    subprocess.run(['git', '-C', args.source_dir, 'archive', '--format=zip',
                    f'--prefix={stem}/', '-o', src_path, 'HEAD'], check=True)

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
                                  'draft': True}).encode())
    for path, name in files:
        upload(args.repo, release['id'], args.token, path, name)
        print(f'uploaded {name}')
    if release['draft']:
        release = api('PATCH', f"/repos/{args.repo}/releases/{release['id']}", args.token,
                      json.dumps({'draft': False}).encode())
    print(f"release: {release['html_url']}")


if __name__ == '__main__':
    main()
