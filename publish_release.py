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
    args = ap.parse_args()

    stem = args.tag
    work = os.path.join(args.log_dir, 'release-assets')
    os.makedirs(work, exist_ok=True)

    apk_name, src_name = asset_names(stem, args.app_name,
                                     args.apk_asset_name, args.source_asset_name)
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
