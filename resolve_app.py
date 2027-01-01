#!/usr/bin/env python3
"""Resolve an app key to the private repository that owns it.

The map lives in the private app-catalog repository, never here, so this public
repository does not tell anyone which apps exist.

    python3 resolve_app.py <app key> --token <github token>

Prints APP_REPO=<owner>/<name> and APP_KEY=<key> as shell assignments.
"""
import argparse
import json
import sys
import urllib.request

MAP_REPO = 'app-catalog'
MAP_PATH = 'apps.json'


def api(path, token):
    req = urllib.request.Request(
        f'https://api.github.com{path}',
        headers={'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github.raw'},
    )
    with urllib.request.urlopen(req) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('app')
    ap.add_argument('--token', required=True)
    ap.add_argument('--owner', default=None)
    args = ap.parse_args()

    owner = args.owner or 'ahmed-qandil'
    raw = api(f'/repos/{owner}/{MAP_REPO}/contents/{MAP_PATH}?ref=main', args.token)
    mapping = json.loads(raw.decode('utf-8'))
    entry = mapping.get(args.app)
    if entry is None:
        sys.exit(f'no entry for {args.app!r} in the private map')
    repo = entry['repo'] if isinstance(entry, dict) else entry
    print(f'APP_REPO={repo}')
    print(f'APP_KEY={args.app}')
    if isinstance(entry, dict) and entry.get('recipe'):
        print(f'APP_RECIPE={entry["recipe"]}')


if __name__ == '__main__':
    main()
