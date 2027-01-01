#!/usr/bin/env python3
"""Secret gate for the build repository.

Every source archive in this repository is published in the open. Ahmed's rule
(27 December 2026): an app's source is fine to publish, a signing key or a
keystore password never is. This script fails when a real secret is found, so
that mistake cannot reach a public repo silently again.

What counts as a real secret:
  1. A keystore or private key file inside an archive (jks, keystore, p12, pfx,
     bks, key, id_rsa and friends), unless it is upstream public test material.
  2. A keystore password written as a literal in a build file inside an archive
     (gradle, properties, sh, yml): storePassword/keyPassword with a quoted
     value, not a property lookup, an environment read or a placeholder.
  3. A keystore password documented in a markdown file inside an archive, where
     the same file also talks about a keystore.
  4. A token literal (ghp_, github_pat_, gho_/ghs_/ghu_/ghr_, AKIA...) anywhere
     in an archive or in a tracked file.

Not a secret, therefore allowed:
  - upstream public test keys that ship with the app source: AOSP's testkey.jks
    (Aurora Store) and the standard debug.keystore;
  - public CA certificates under res/raw (google_roots_ca.pem, isrg_root_x1.pem);
  - test fixtures inside src/test and src/androidTest (throwaway keystores the
    tests generate themselves);
  - code that only mentions a password: a variable name, an error message, or a
    reference to a property or an environment variable.

Anything else that looks like a finding but is known public material goes into
secret-scan-allow.txt, one line per entry, as
    <archive>::<member glob>::<reason>
so the exception is named and reviewed instead of being silently ignored.

Usage: python3 secret-scan.py [--root .]
Exit 0 when clean, 1 when a real secret is found.
"""
import fnmatch
import os
import re
import sys
import zipfile

ALLOWED_KEY_FILES = {"testkey.jks", "debug.keystore"}
ALLOWED_PEM = {"google_roots_ca.pem", "isrg_root_x1.pem"}
KEY_FILE_RE = re.compile(r"(\.jks|\.keystore|\.p12|\.pfx|\.bks|\.key)$", re.I)
PRIVATE_KEY_NAME_RE = re.compile(r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$")
BUILD_FILE_RE = re.compile(
    r"(\.gradle|\.gradle\.kts|\.properties|\.sh|\.yml|\.yaml|\.cfg|\.ini)$", re.I
)
TEST_PATH_RE = re.compile(r"(^|/)(src/test|src/androidTest|test|androidTest)/", re.I)
ASSIGN_RE = re.compile(
    r"""(?ix)
    \b(storePassword|keyPassword|storePass|keyPass|store_password|key_password)
    \s*[:=]\s*(?P<value>"(?:[^"\\]|\\.){3,}"|'(?:[^'\\]|\\.){3,}')
    """
)
NOT_A_SECRET_VALUE = re.compile(
    r"""(?ix)^(
        props\[|project\.|System\.getenv|System\.getProperty|os\.environ|
        process\.env|\$\{|<|x{3,}|\*{3,}|\.\.\.|your[_-]|placeholder|
        none|null|true|false|password|passphrase|android
    )"""
)
DOC_RE = re.compile(
    r"""(?ix)
    (باسورد[^\n:=]{0,20}|كلمة\s*السر|store\s*password|key\s*password)
    [^\n:=]{0,30}[:=]\s*`?(?P<value>[A-Za-z0-9!@#$%^&*_\-\.]{6,})`?
    """
)
TOKEN_RE = re.compile(
    r"(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16})"
)
TEXT_SUFFIXES = (
    ".gradle", ".kts", ".properties", ".md", ".txt", ".yml", ".yaml", ".xml",
    ".json", ".sh", ".ps1", ".java", ".kt", ".py", ".cfg", ".ini", ".toml",
)


def load_allowlist(root):
    entries = []
    path = os.path.join(root, "secret-scan-allow.txt")
    if not os.path.exists(path):
        return entries
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("::")
            if len(parts) < 2:
                continue
            entries.append(
                (parts[0].strip(), parts[1].strip(), parts[2].strip() if len(parts) > 2 else "")
            )
    return entries


def is_allowed(archive, member, allowlist):
    base = member.rsplit("/", 1)[-1]
    for allowed_archive, pattern, _reason in allowlist:
        if allowed_archive not in ("*", os.path.basename(archive)):
            continue
        if fnmatch.fnmatch(member, pattern) or fnmatch.fnmatch(base, pattern):
            return True
    return False


def check_archive(path, allowlist, findings, allowed):
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        findings.append((path, "-", "not a readable zip"))
        return
    with zf:
        for info in zf.infolist():
            name = info.filename
            if info.is_dir():
                continue
            base = name.rsplit("/", 1)[-1]
            if KEY_FILE_RE.search(base) or PRIVATE_KEY_NAME_RE.search(name):
                if base in ALLOWED_KEY_FILES or base in ALLOWED_PEM:
                    allowed.append((path, name, "upstream public test key or CA"))
                elif is_allowed(path, name, allowlist):
                    allowed.append((path, name, "allowlisted"))
                else:
                    findings.append((path, name, "key material inside the archive"))
                continue
            if not name.lower().endswith(TEXT_SUFFIXES) or info.file_size > 2_000_000:
                continue
            try:
                data = zf.read(info).decode("utf-8", "replace")
            except Exception as exc:
                findings.append((path, name, "could not be read: %s" % exc))
                continue
            hits = []
            if BUILD_FILE_RE.search(name) and not TEST_PATH_RE.search(name):
                for match in ASSIGN_RE.finditer(data):
                    value = match.group("value").strip("\"'")
                    if NOT_A_SECRET_VALUE.match(value):
                        continue
                    hits.append("literal %s in a build file" % match.group(1))
            if name.lower().endswith(".md") and re.search(r"(?i)keystore|\.jks", data):
                for match in DOC_RE.finditer(data):
                    value = (match.group("value") or "").strip("`")
                    if NOT_A_SECRET_VALUE.match(value):
                        continue
                    hits.append("keystore password written out in the docs")
                    break
            if TOKEN_RE.search(data):
                hits.append("token literal")
            for hit in hits:
                if is_allowed(path, name, allowlist):
                    allowed.append((path, name, hit + " (allowlisted)"))
                else:
                    findings.append((path, name, hit))


def check_loose_file(path, rel, allowlist, findings, allowed):
    if not rel.lower().endswith(TEXT_SUFFIXES):
        return
    try:
        with open(path, "rb") as handle:
            text = handle.read(2_000_000).decode("utf-8", "replace")
    except Exception:
        return
    if TOKEN_RE.search(text):
        if is_allowed(rel, rel, allowlist):
            allowed.append((rel, rel, "token literal (allowlisted)"))
        else:
            findings.append((rel, rel, "token literal"))


def main():
    root = "."
    if "--root" in sys.argv:
        root = sys.argv[sys.argv.index("--root") + 1]
    allowlist = load_allowlist(root)
    findings, allowed = [], []
    archives = 0
    for name in sorted(os.listdir(root)):
        if name.lower().endswith(".zip"):
            archives += 1
            check_archive(os.path.join(root, name), allowlist, findings, allowed)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
        for filename in filenames:
            if filename.lower().endswith(".zip"):
                continue
            full = os.path.join(dirpath, filename)
            check_loose_file(full, os.path.relpath(full, root), allowlist, findings, allowed)

    print("secret gate: scanned %d source archives" % archives)
    for archive, member, reason in allowed:
        print("  allowed: %s :: %s :: %s" % (archive, member, reason))
    if not findings:
        print("secret gate: clean - no signing key, keystore password or token")
        return 0
    print("secret gate: %d real finding(s)" % len(findings))
    for archive, member, reason in findings:
        print("  FAIL: %s :: %s :: %s" % (archive, member, reason))
    return 1


if __name__ == "__main__":
    sys.exit(main())
