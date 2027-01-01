#!/usr/bin/env python3
"""Refuse a public checkout that carries a build input, and refuse a workflow
that could put one there.

This repository is public and holds tooling only. The rule it enforces:
no source tree, no APK, no archive, no report, no log, ever committed, and no
workflow that commits or pushes anything.

    python3 guard.py <checkout root>

Exit 0 means the tree is clean. Exit 1 lists everything that broke the rule.
"""
import os
import re
import sys

BAD_SUFFIX = ('.apk', '.aab', '.apks', '.zip', '.jar', '.aar', '.dex', '.class', '.so')
BAD_DIR = ('app/src', 'build', '.gradle', 'source')
BAD_WORKFLOW = re.compile(r'\bgit\s+(commit|push|tag|add|checkout\s+-b)\b', re.I)
# a workflow may use a published action; anything else that looks like owner/repo,
# and any explicit github.com/<owner>/<repo> URL, is a private repository name
PUBLIC_ACTIONS = {
    'actions/checkout', 'actions/setup-java', 'actions/upload-artifact',
    'actions/download-artifact', 'actions/cache', 'actions/github-script',
    'android-actions/setup-android', 'gradle/actions/setup-gradle',
    'softprops/action-gh-release', 'gradle/actions/setup-gradle',
}
USES = re.compile(r'uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)')
URL = re.compile(r'github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)')
REPOSITORY = re.compile(r'^\s*repository:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)', re.M)

problems = []


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.'
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != '.git']
        rel_base = os.path.relpath(base, root)
        for d in list(dirs):
            path = os.path.normpath(os.path.join(rel_base, d))
            if any(path == bad or path.startswith(bad + os.sep) for bad in BAD_DIR):
                problems.append(f'directory that looks like a build input: {path}')
        for name in files:
            path = os.path.normpath(os.path.join(rel_base, name))
            if name.endswith(BAD_SUFFIX):
                problems.append(f'build output or archive committed: {path}')
            try:
                size = os.path.getsize(os.path.join(base, name))
            except OSError:
                continue
            if size > 2_000_000:
                problems.append(f'file larger than 2 MB: {path} ({size} bytes)')

    workflows = os.path.join(root, '.github', 'workflows')
    if os.path.isdir(workflows):
        for name in sorted(os.listdir(workflows)):
            path = os.path.join(workflows, name)
            if not os.path.isfile(path):
                continue
            text = open(path, encoding='utf-8', errors='ignore').read()
            if BAD_WORKFLOW.search(text):
                problems.append(f'workflow commits or pushes: {name}')
            named = set(USES.findall(text)) | set(URL.findall(text)) | set(REPOSITORY.findall(text))
            for hit in sorted(named - PUBLIC_ACTIONS):
                problems.append(f'workflow names a repository: {name} -> {hit}')

    if problems:
        print('GUARD FAILED')
        for p in problems:
            print('  - ' + p)
        sys.exit(1)
    print('GUARD PASSED: tooling only, no build input, no workflow that writes to git')


if __name__ == '__main__':
    main()
