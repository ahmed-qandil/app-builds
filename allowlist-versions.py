#!/usr/bin/env python3
"""Report apps whose allowlist version is not the tag that is actually published.

The version field in rules-allowlist.json is the record of which build of an app
was reviewed; no rule reads it, but a stale value makes the record lie, so it is
compared here against each private repository's newest published release.

Two repositories hold two apps each (amaradio-arabic holds AMARadio and the M3U
player; pyrunner holds both PyRunner entries), and a release carries no
applicationId, so those repositories are listed and skipped rather than guessed.

    python3 allowlist-versions.py [--token PATH] [--allowlist PATH]

Exit 0 when every comparable app matches, 1 when at least one has drifted.
"""
import argparse, json, os, sys, urllib.request

def api(url, token):
    req = urllib.request.Request(url, headers={
        'Authorization': 'token ' + token,
        'Accept': 'application/vnd.github+json'})
    with urllib.request.urlopen(req, timeout=30) as fh:
        return json.load(fh)

def latest_published(repo, token):
    rels = api('https://api.github.com/repos/%s/releases?per_page=50' % repo, token)
    pub = [r for r in rels if not r.get('draft') and r.get('published_at')]
    if not pub:
        return None
    return max(pub, key=lambda r: r['published_at'])['tag_name']

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--token', default='/tmp/pat.txt')
    ap.add_argument('--allowlist', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rules-allowlist.json'))
    args = ap.parse_args()
    token = open(args.token).read().strip()
    apps = json.load(open(args.allowlist))['apps']
    by_repo = {}
    for key, app in apps.items():
        by_repo.setdefault(app['repo'], []).append(key)
    drift, skipped, unknown = [], [], []
    for repo, keys in sorted(by_repo.items()):
        if len(keys) > 1:
            skipped.append((repo, keys))
            continue
        key = keys[0]
        try:
            tag = latest_published(repo, token)
        except Exception as exc:
            unknown.append((key, repo, str(exc)[:60]))
            continue
        if tag is None:
            unknown.append((key, repo, 'no published release'))
            continue
        if apps[key].get('version') != tag:
            drift.append((key, apps[key].get('version'), tag))
    for key, cur, tag in drift:
        print('DRIFT  %-22s allowlist %-20s published %s' % (key, cur, tag))
    for repo, keys in skipped:
        print('SKIP   %-45s holds %s - a release carries no applicationId' % (repo, ' and '.join(keys)))
    for key, repo, why in unknown:
        print('UNKNOWN %-21s %-45s %s' % (key, repo, why))
    print('%d drifted, %d skipped, %d unknown, %d compared' % (
        len(drift), len(skipped), len(unknown), len(by_repo) - len(skipped) - len(unknown)))
    return 1 if drift else 0

if __name__ == '__main__':
    sys.exit(main())
