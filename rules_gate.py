#!/usr/bin/env python3
"""
rules_gate.py - Ahmed's app rules, checked mechanically on every build of every app.

One file, standard library only. Runs anywhere: a laptop, a container, a GitHub
Actions runner.

    python3 rules_gate.py --app termux --source /path/to/source
    python3 rules_gate.py --app termux --source tree --apk app.apk --aapt2 /opt/aapt2/aapt2
    python3 rules_gate.py --app termux --source tree --lint-xml app/build/reports/lint-results.xml
    python3 rules_gate.py --list-apps
    python3 rules_gate.py --app termux --source tree --json /tmp/termux.json

Exit codes: 0 every rule passed, 1 at least one rule failed, 2 bad usage.

The rules live in rules-allowlist.json, one entry per app. Nothing about an app is
hard-coded in this script; a new app is a new entry in that file.
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET

ANDROID_NS = '{http://schemas.android.com/apk/res/android}'
TOOLS_NS = '{http://schemas.android.com/tools}'

SKIP_DIRS = {
    '.git', '.gradle', '.idea', 'build', 'node_modules', 'dist', 'out', '.cxx',
    '__pycache__', '.kotlin', '.externalNativeBuild', '.venv', 'venv',
}

CODE_EXT = {'.kt', '.java', '.xml', '.gradle', '.kts', '.properties', '.toml',
            '.pro', '.dart', '.py', '.js', '.ts', '.html', '.cfg', '.yml', '.yaml',
            '.sh', '.mk', '.cmake'}

# URLs that are XML plumbing or license boilerplate, not links a user can tap.
LINK_NOISE = (
    'schemas.android.com', 'www.w3.org', 'xmlpull.org', 'www.gnu.org',
    'apache.org/licenses', 'opensource.org/licenses', 'creativecommons.org/licenses',
    'json-schema.org', 'www.eclipse.org/legal', 'developer.android.com/studio/',
    # parser feature flags and SOAP/XML identifiers, not links a user can tap
    'apache.org/xml/features', 'xml.org/sax/features', 'schemas.xmlsoap.org',
    'xml.apache.org', 'oracle.com/xml/jaxp',
    # RFC 2606 reserved domain: guaranteed not to resolve, used for fixtures and previews
    'example.invalid',
)

TRACKER_WORDS = (
    'firebase', 'crashlytics', 'sentry', 'glitchtip', 'bugsnag', 'appsflyer',
    'adjust', 'amplitude', 'mixpanel', 'segment', 'google-analytics',
    'play-services-ads', 'play-services-measurement', 'unityads', 'applovin',
    'ironsource', 'onesignal', 'datadog', 'newrelic', 'facebook-android-sdk',
    'com.facebook.ads', 'branch.io', 'kochava', 'yandex.metrica', 'appmetrica',
    'instabug', 'smartlook', 'countly', 'matomo', 'posthog', 'hockeyapp',
)

TRACKER_MANIFEST = (
    'com.google.firebase', 'io.sentry', 'com.google.android.gms.analytics',
    'com.appsflyer', 'com.adjust.sdk', 'com.crashlytics', 'com.flurry',
    'com.onesignal', 'com.amplitude', 'com.mixpanel', 'com.segment',
    'com.facebook.appevents', 'com.google.android.gms.tagmanager',
)

LOG_PATTERNS = [
    (re.compile(r'\bLog\.[vdwie]\s*\('), 'android.util.Log call'),
    (re.compile(r'\bandroid\.util\.Log\b'), 'android.util.Log reference'),
    (re.compile(r'\bTimber\.'), 'Timber call'),
    (re.compile(r'\bprintln\s*\('), 'println call'),
    (re.compile(r'\bprintStackTrace\s*\('), 'printStackTrace call'),
    (re.compile(r'\bSystem\.out\.print'), 'System.out.print call'),
    (re.compile(r'\bLog\.wtf\s*\('), 'Log.wtf call'),
    (re.compile(r'\bXLog\.'), 'XLog call'),
]

UPDATE_PATTERNS = [
    (re.compile(r'\bcheckForUpdates?\b', re.I), 'update check'),
    (re.compile(r'\bUpdateChecker\b'), 'updater class'),
    (re.compile(r'\bAppUpdater\b'), 'updater class'),
    (re.compile(r'\bUpdateManager\b'), 'update manager'),
    (re.compile(r'\bAppUpdateManager\b'), 'in-app update'),
    (re.compile(r'\binAppUpdate\b'), 'in-app update'),
    (re.compile(r'\bcheckVersion\b|\bVersionChecker\b|\bversionCheck\b'), 'version check'),
    (re.compile(r'FirebaseAppDistribution'), 'app distribution'),
    (re.compile(r'market://details'), 'store intent'),
    (re.compile(r'play\.google\.com/store/apps/details'), 'store link'),
]

SIGCHECK_PATTERNS = [
    (re.compile(r'\bsigningInfo\b'), 'signing info'),
    (re.compile(r'GET_SIGNATURES'), 'signature read'),
    (re.compile(r'GET_SIGNING_CERTIFICATES'), 'signing certificate read'),
    (re.compile(r'\bcheckSignature\b|\bverifySignature\b|\bsignatureHash\b'), 'signature check'),
    (re.compile(r'\bapkContentsSigners\b'), 'signer read'),
]

SECRET_FILE = re.compile(
    r'(^|/)([^/]*\.(jks|keystore|bks|p12|pfx|pem|key)|key\.properties|keystore\.properties|'
    r'signing\.properties|google-services\.json|GoogleService-Info\.plist|id_rsa|\.env)$', re.I)

SECRET_CONTENT = [
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----'), 'private key block'),
    (re.compile(r'AIza[0-9A-Za-z_\-]{35}'), 'Google API key'),
    # a digit is required: a real token is machine-generated and carries digits, while a label
    # or a help string that spells out the shape of a token (github_pat_ followed by lowercase
    # words) does not. Morphe's settings_advanced_github_pat_export_include_label is that label.
    (re.compile(r'(?=[A-Za-z0-9_]*\d)(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})'),
     'GitHub token'),
    (re.compile(r'xox[baprs]-[A-Za-z0-9-]{10,}'), 'Slack token'),
    (re.compile(r'AKIA[0-9A-Z]{16}'), 'AWS key'),
    (re.compile(r'\bsk-[A-Za-z0-9]{24,}'), 'API secret key'),
]

# Groovy allows `storePassword "x"` with no `=`, so the separator is optional.
PASSWORD_LINE = re.compile(
    r'^\s*(storePassword|keyPassword|storeFile|keyAlias|signingPassword|keystorePassword)'
    r'\s*(?:[=:]\s*)?(\S.*)$')


class App:
    def __init__(self, key, data):
        self.key = key
        self.name = data.get('name', key)
        self.repo = data.get('repo', '')
        self.version = data.get('version', '')
        self.application_id = data.get('application_id')
        self.offered_locales = data.get('offered_locales')
        self.internet = bool(data.get('internet', False))
        self.notification = data.get('notification_permission', 'denied')
        self.permissions = data.get('permissions')  # None = unknown, skip the equality check
        self.arabic_missing_ok = set(data.get('arabic_missing_ok', []))
        self.hardcoded_ok = data.get('hardcoded_ok', [])
        # a file-level allow, so each entry may carry its reason: "path" or {"path", "why"}
        self.logs_allow = [e['path'] if isinstance(e, dict) else e for e in data.get('logs_allow', [])]
        self.logs_why = {e['path']: e.get('why', '') for e in data.get('logs_allow', []) if isinstance(e, dict)}
        self.nonnull_allow = data.get('nonnull_allow', [])
        # an entry is a bare link, or {"link": ..., "why": ...} so the reason sits on the same line
        self.links_allow = [e['link'] if isinstance(e, dict) else e for e in data.get('links_allow', [])]
        self.links_why = {e['link']: e.get('why', '') for e in data.get('links_allow', []) if isinstance(e, dict)}
        self.updates_allow = data.get('updates_allow', [])
        self.secrets_allow = data.get('secrets_allow', [])
        self.keystore_assets = data.get('keystore_assets', {})
        self.sigcheck_allow = data.get('sigcheck_allow', {})
        self.a11y_allow = data.get('a11y_allow', [])
        self.trackers_allow = data.get('trackers_allow', [])
        self.notes = data.get('notes', '')


class Report:
    def __init__(self):
        self.rules = {}

    def add(self, rule, status, violations=None, note=''):
        self.rules[rule] = {
            'status': status,
            'count': len(violations or []),
            'violations': violations or [],
            'note': note,
        }

    def failed(self):
        return [r for r, v in self.rules.items() if v['status'] == 'fail']

    def to_json(self, app):
        return {
            'app': app.key if app else '',
            'source_files': getattr(self, 'source_files', None),
            'name': app.name if app else '',
            'repo': app.repo if app else '',
            'version': app.version if app else '',
            'failed': self.failed(),
            'rules': self.rules,
        }


class Source:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self._cache = {}
        self.files = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            # test sources are not shipped code: a credential in a test fixture or a PEM header in
            # a test's own regex is not something the app does. No source rule reads them.
            if os.path.basename(dirpath) in ('test', 'androidTest') and \
                    os.path.basename(os.path.dirname(dirpath)) == 'src':
                dirnames[:] = []
                continue
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, self.root).replace(os.sep, '/')
                try:
                    if os.path.getsize(full) > 8 * 1024 * 1024:
                        continue
                except OSError:
                    continue
                self.files.append(rel)

    def read(self, rel):
        if rel in self._cache:
            return self._cache[rel]
        try:
            with open(os.path.join(self.root, rel), 'r', encoding='utf-8', errors='replace') as fh:
                text = fh.read()
        except OSError:
            text = ''
        self._cache[rel] = text
        return text

    def by_ext(self, exts):
        return [f for f in self.files if os.path.splitext(f)[1].lower() in exts]

    def manifests(self):
        return [f for f in self.files
                if f.endswith('AndroidManifest.xml') and not NON_SHIPPED.search(f)]

    def app_manifest(self):
        """The app module's manifest: app/src/main first, then other app/ manifests, then the
        launcher, then shortest.

        app/src/main is named first because a flavour's manifest is not the app: Aurora Store
        carries app/src/huawei and app/src/preload beside app/src/main, and picking the
        alphabetically-first app/ manifest read the Huawei variant - two permissions, neither
        of them the ones the app asks for - and seeded an allowlist entry from it.
        """
        main = [m for m in self.manifests() if m.endswith('app/src/main/AndroidManifest.xml')]
        if main:
            return sorted(main, key=lambda p: (p.count('/'), p))[0]
        mine = [m for m in self.manifests() if m.startswith('app/')]
        if mine:
            return sorted(mine, key=lambda p: (p.count('/'), p))[0]
        best = None
        for m in self.manifests():
            text = self.read(m)
            if 'android.intent.category.LAUNCHER' in text:
                if best is None or m.count('/') < best.count('/'):
                    best = m
        if best:
            return best
        cands = self.manifests()
        return sorted(cands, key=lambda p: (p.count('/'), p))[0] if cands else None

    def res_roots(self):
        """Every res/ directory in the tree, as relative paths."""
        out = set()
        for f in self.files:
            m = re.search(r'(?:^|/)res/', f)
            if m:
                out.add(f[:m.end()])
        return sorted(out)


_STRIP_CACHE = {}


def stripped(src, rel):
    if rel not in _STRIP_CACHE:
        _STRIP_CACHE[rel] = strip_kotlin(src.read(rel))
    return _STRIP_CACHE[rel]


def strip_kotlin(text):
    """Blank out comments and string literals, keeping line structure."""
    out = []
    i, n = 0, len(text)
    state = None  # None, 'line', 'block', 'str', 'char', 'raw'
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ''
        if state is None:
            if c == '/' and nxt == '/':
                state = 'line'
                out.append('  ')
                i += 2
                continue
            if c == '/' and nxt == '*':
                state = 'block'
                out.append('  ')
                i += 2
                continue
            if c == '"' and text[i:i + 3] == '"""':
                state = 'raw'
                out.append('   ')
                i += 3
                continue
            if c == '"':
                state = 'str'
                out.append(' ')
                i += 1
                continue
            if c == "'":
                state = 'char'
                out.append(' ')
                i += 1
                continue
            out.append(c)
            i += 1
            continue
        if state == 'line':
            if c == '\n':
                state = None
                out.append('\n')
            else:
                out.append(' ')
            i += 1
            continue
        if state == 'block':
            if c == '*' and nxt == '/':
                state = None
                out.append('  ')
                i += 2
                continue
            out.append('\n' if c == '\n' else ' ')
            i += 1
            continue
        if state == 'raw':
            if text[i:i + 3] == '"""':
                state = None
                out.append('   ')
                i += 3
                continue
            out.append('\n' if c == '\n' else ' ')
            i += 1
            continue
        if state in ('str', 'char'):
            if c == '\\' and i + 1 < n:
                out.append('  ')
                i += 2
                continue
            if (state == 'str' and c == '"') or (state == 'char' and c == "'"):
                state = None
            out.append('\n' if c == '\n' else ' ')
            i += 1
            continue
    return ''.join(out)


def split_args(block):
    args, depth, cur = [], 0, ''
    for ch in block:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == ',' and depth == 0:
            args.append(cur)
            cur = ''
            continue
        cur += ch
    if cur.strip():
        args.append(cur)
    return args


def line_of(text, pos):
    return text.count('\n', 0, pos) + 1


def is_english_literal(value):
    if not value or len(value.strip()) < 2:
        return False
    v = value.strip()
    if re.search(r'[\u0600-\u06FF]', v):
        return False            # already Arabic
    if re.fullmatch(r'\s*(\$\{[^}]*\}|\$[A-Za-z_][\w.]*|\s)+', v):
        return False            # only interpolated values and spacing, no words
    if v.startswith('@') or v.startswith('?') or v.startswith('#'):
        return False
    if not re.search(r'[A-Za-z]{2,}', v):
        return False
    # a bare format placeholder, a number, a dimension or a colour is not prose
    if re.fullmatch(r'[%\d\s.,:/+-]*[a-zA-Z%]?[%\d\s.,:/+-]*', v):
        return False
    # a brand name, a package id or an all-caps technical token reads the same in Arabic
    if v.strip().lower() in BRANDS or TECH_TOKEN.match(v.strip()):
        return False
    # a composed string (Kotlin/Java interpolation), a filesystem path or a shell command is not
    # prose the translator can work on
    if '$' in v or v.startswith('/') or '=' in v or v.startswith('export '):
        return False
    if len(v) <= 3 and ' ' not in v:
        return False                      # a glyph such as "Aa", a unit, a two-letter code
    if v.lower() in ('true', 'false', 'null', 'none', 'ok'):
        return False                      # a value being shown, not a word to translate
    if re.fullmatch(r'[\w{}%:.,\-/\\\s]*[{%%][\w{}%:.,\-/\\\s]*', v):
        return False                      # "{name}_{n:02}" and friends are patterns, not prose
    return True


def parse_strings(src, res_root):
    """name -> (value, translatable) for every string, plurals and array in values/*.xml."""
    out = {}
    for f in src.files:
        if not f.startswith(res_root + 'values/') or not f.endswith('.xml') or not ships(f):
            continue
        try:
            root = ET.fromstring(src.read(f))
        except ET.ParseError:
            continue
        for el in root:
            if el.tag not in ('string', 'plurals', 'string-array'):
                continue
            name = el.get('name')
            if not name:
                continue
            translatable = el.get(TOOLS_NS + 'ignore') is None and el.get('translatable') != 'false'
            if el.tag == 'string-array':
                # An array whose items are all resource references carries no text of its own:
                # each item resolves in the reader's locale on its own, so the array needs no
                # Arabic copy and asking for one asks for a duplicate.
                items = [''.join(item.itertext()).strip() for item in el]
                items = [i for i in items if i]
                if items and all(i.startswith('@') for i in items):
                    translatable = False
            if el.tag == 'string':
                value = ''.join(el.itertext())
            else:
                value = ''.join(''.join(item.itertext()) for item in el)
            out[name] = (value, translatable)
    return out


def parse_arabic(src, res_root, folders=('values-ar', 'values-b+ar')):
    """Arabic values from the folders the app can actually resolve.

    The folder name is matched exactly: values-ar-rSA is a Saudi-only folder, and a string in it
    does not answer a device asking for plain ar.
    """
    out = {}
    for f in src.files:
        if not f.startswith(res_root) or not f.endswith('.xml') or not ships(f):
            continue
        if f[len(res_root):].split('/', 1)[0] not in folders:
            continue
        try:
            root = ET.fromstring(src.read(f))
        except ET.ParseError:
            continue
        for el in root:
            name = el.get('name')
            if not name:
                continue
            if el.tag == 'string':
                out[name] = ''.join(el.itertext())
            else:
                out[name] = ''.join(''.join(item.itertext()) for item in el)
    return out


# ---------------------------------------------------------------- rules


RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE = 0x0200
RES_TABLE_TYPE_TYPE = 0x0201
RES_STRING_POOL = 0x0001


def _chunks(buf, start, end):
    """Walk a chunk sequence, yielding (type, offset, size, header_size)."""
    off = start
    while off + 8 <= end:
        ctype, hsize, csize = struct.unpack_from('<HHI', buf, off)
        if csize < 8 or off + csize > end:
            return
        yield ctype, off, csize, hsize
        off += csize


def _config_language(buf, off, size):
    """Language code from a ResTable_config, or None for the default configuration."""
    if size < 10 or off + 10 > len(buf):
        return None
    lang = buf[off + 8:off + 10]
    if lang == b'\x00\x00' or lang[0] == 0:
        return None
    if lang[0] & 0x80:                       # packed three-letter code
        first, second = lang[0], lang[1]
        base = ord('a')
        return ''.join(chr(base + v) for v in (
            (first & 0x7c) >> 2,
            ((first & 0x03) << 3) | ((second & 0xe0) >> 5),
            second & 0x1f))
    return lang.decode('ascii', 'replace').strip('\x00')


def _config_locale(buf, off, size):
    """Full locale from a ResTable_config: 'ar', 'ar-SA', or None for the default config."""
    lang = _config_language(buf, off, size)
    if not lang:
        return None
    if size >= 12 and off + 12 <= len(buf):
        country = buf[off + 10:off + 12]
        if country[0] and not (country[0] & 0x80):
            code = country.decode('ascii', 'replace').strip('\x00')
            if len(code) == 2:
                return '%s-%s' % (lang, code.upper())
    return lang


def apk_locales_full(apk_path):
    """Locale qualifiers packaged in an APK, language and region, read from resources.arsc."""
    import zipfile
    with zipfile.ZipFile(apk_path) as zf:
        try:
            buf = zf.read('resources.arsc')
        except KeyError:
            return None
    if len(buf) < 12:
        return None
    out = set()
    table_hsize = struct.unpack_from('<H', buf, 2)[0]
    for ctype, off, csize, hsize in _chunks(buf, table_hsize, len(buf)):
        if ctype != RES_TABLE_PACKAGE:
            continue
        for itype, ioff, isize, ihsize in _chunks(buf, off + hsize, off + csize):
            if itype != RES_TABLE_TYPE_TYPE or ihsize < 20:
                continue
            cfg_off = ioff + 20
            cfg_size = struct.unpack_from('<I', buf, cfg_off)[0] if cfg_off + 4 <= len(buf) else 0
            loc = _config_locale(buf, cfg_off, cfg_size)
            if loc:
                out.add(loc)
    return out


def rule_locale_config_apk(src, app, rep, apk):
    """The locales the APK actually carries must answer the locales the app offers.

    Morphe's APK carried en-US only while the app offered ar: Android 13+ then drops the app's
    own language choice and falls back to the system default.
    """
    if not apk:
        rep.add('locale_config_apk', 'skip', note='no --apk given')
        return
    shipped = apk_locales_full(apk)
    if shipped is None:
        rep.add('locale_config_apk', 'fail',
                [(apk, 0, 'could not read resources.arsc; the packaged locales are unknown')])
        return
    by_lang = {}
    for loc in shipped:
        by_lang.setdefault(loc.split('-')[0], set()).add(loc)
    offered, source = offered_locales(src, app)
    bad = []
    for loc in offered:
        if loc.split('-')[0] == 'en':
            continue
        if locale_resolves(loc, by_lang):
            continue
        bad.append((apk, 0,
                    'the app offers "%s" (%s) but the APK carries %s. Android 13+ will not offer a '
                    'language the packaged resources cannot answer, so the choice falls back to the '
                    'system default. Fix: ship values-%s (a plain language folder answers every '
                    'region) and rebuild.' % (
                        loc, source, ', '.join(sorted(shipped)) or 'no locales at all',
                        loc.split('-')[0])))
    note = 'offers %s (%s); APK carries %s' % (
        ', '.join(offered), source, ', '.join(sorted(shipped)) or 'no locales')
    if bad:
        rep.add('locale_config_apk', 'fail', bad, note)
    else:
        rep.add('locale_config_apk', 'pass', note=note)


def apk_locales(apk_path):
    """Resource language codes packaged in an APK, read straight from resources.arsc."""
    import zipfile
    with zipfile.ZipFile(apk_path) as zf:
        try:
            buf = zf.read('resources.arsc')
        except KeyError:
            return None
    if len(buf) < 12:
        return None
    langs = set()
    # the table header itself is a chunk; the packages start after it
    table_hsize = struct.unpack_from('<H', buf, 2)[0]
    for ctype, off, csize, hsize in _chunks(buf, table_hsize, len(buf)):
        if ctype != RES_TABLE_PACKAGE:
            continue
        for itype, ioff, isize, ihsize in _chunks(buf, off + hsize, off + csize):
            if itype != RES_TABLE_TYPE_TYPE or ihsize < 20:
                continue
            cfg_off = ioff + 20
            cfg_size = struct.unpack_from('<I', buf, cfg_off)[0] if cfg_off + 4 <= len(buf) else 0
            lang = _config_language(buf, cfg_off, cfg_size)
            if lang:
                langs.add(lang)
    return langs


LEANBACK_LAUNCHER = 'LEANBACK_LAUNCHER'
TV_FEATURE_REQUIRED = re.compile(
    r'android\.software\.leanback[^>]{0,200}?android:required\s*=\s*"true"', re.S)



def rule_xml_wellformed(src, app, rep):
    """Every XML the tree ships must parse.

    A layout with an unclosed tag is not a style problem: the resource step fails and nothing
    compiles. A text-level rule that looks for attributes cannot see it, and a build is a slow
    way to find out, so the tree is parsed here first.
    """
    bad = []
    for rel in src.by_ext({'.xml'}):
        path = os.path.join(src.root, rel)
        try:
            ET.parse(path)
        except ET.ParseError as e:
            line = getattr(e, 'position', (0, 0))[0]
            bad.append((rel, line, str(e).replace('\n', ' ')))
        except OSError:
            continue
    if bad:
        rep.add('xml_wellformed', 'fail', bad,
                '%d XML file(s) do not parse; the build stops at the resource step' % len(bad))
    else:
        rep.add('xml_wellformed', 'pass', note='%d XML file(s) parse' % len(src.by_ext({'.xml'})))

def rule_launcher_exception(src, app, rep):
    """A launcher exception must be honest, and a TV claim must carry a TV launcher.

    MissingLeanbackLauncher asks "where is your TV launcher". Two ways it is answered here,
    neither of which is "the tree simply has no TV launcher":

    1. A manifest that claims TV support (`android.software.leanback` required=true, or a
       leanback intent filter) without a LEANBACK_LAUNCHER is the defect lint reports, whether
       or not anyone switched the check off.
    2. A module that switches the check off must stay a module without a launcher, and the
       tree must still declare the TV launcher the exception is about.

    A phone-only app with no TV launcher and no exception passes: that is a phone app, not a
    defect. The app module must still declare some launcher, or the app cannot be opened.
    """
    manifests = src.manifests()
    texts = {}
    for m in manifests:
        try:
            texts[m] = src.read(m)
        except OSError:
            texts[m] = ''
    has_leanback = any(LEANBACK_LAUNCHER in t for t in texts.values())

    violations = []
    for m in manifests:
        t = texts[m]
        if LEANBACK_LAUNCHER in t:
            continue
        if TV_FEATURE_REQUIRED.search(t) or 'category.LEANBACK' in t:
            violations.append((m, 0,
                               'this manifest claims TV support but declares no '
                               'LEANBACK_LAUNCHER, which is exactly what MissingLeanbackLauncher '
                               'reports. Fix: add the TV launcher, or set '
                               'android.software.leanback required="false".'))

    off = []
    for rel in src.files:
        if rel.endswith('build.gradle') or rel.endswith('build.gradle.kts'):
            module = rel.rsplit('/build.gradle', 1)[0].rsplit('/build.gradle.kts', 1)[0]
        elif rel.endswith('lint.xml'):
            module = rel.rsplit('/lint.xml', 1)[0]
        else:
            continue
        try:
            text = strip_comments(src.read(rel))
        except OSError:
            continue
        if 'MissingLeanbackLauncher' in text and module not in off:
            off.append(module)

    if off and not has_leanback:
        violations.append((off[0] + '/lint.xml', 0,
                           'the launcher check is switched off in %s, but no manifest in the tree '
                           'declares LEANBACK_LAUNCHER, so the reason written for the exception is '
                           'no longer true.' % off[0]))
    for module in off:
        mine = [m for m in manifests if m.startswith(module + '/')]
        main = [m for m in mine if '/src/main/' in m or m == module + '/AndroidManifest.xml']
        variants = [f for f in src.files
                    if f.startswith(module + '/src/') and f.endswith('/AndroidManifest.xml')
                    and '/src/main/' not in f]
        if variants and any(LEANBACK_LAUNCHER in texts.get(m, '') for m in main):
            continue          # the module answers the question; the exception is about a variant
        for m in mine:
            t = texts.get(m, '')
            if LEANBACK_LAUNCHER in t or 'category.LAUNCHER' in t:
                violations.append((m, 0,
                                   'this module declares a launcher, so the launcher check must be '
                                   'switched back on in %s' % module))

    # Whether an app has a launcher at all is not decidable from the tree: Morphe injects its
    # launcher as activity-aliases generated by the build, and a flavor manifest can carry one.
    # So a missing launcher is a note, never a failure - the two failures above are the ones
    # that are true or false from the tree alone.
    note_extra = ''
    app_manifest = src.app_manifest()
    if app_manifest and not any('category.LAUNCHER' in t or LEANBACK_LAUNCHER in t
                                for t in texts.values()):
        note_extra = ('; no launcher is declared in the tree - fine if the build generates one, '
                      'a problem if it does not')

    if violations:
        rep.add('launcher_exception', 'fail', violations,
                'launcher exceptions must be honest and TV claims need a TV launcher')
    else:
        note = 'phone launcher only, no TV claim and no exception'
        if has_leanback:
            note = 'LEANBACK_LAUNCHER declared'
        if off:
            note += '; %d module(s) switch the launcher check off honestly' % len(off)
        rep.add('launcher_exception', 'pass', note=note + note_extra)

def rule_locales_source(src, app, rep):
    bad = []
    allowed = {'ar', 'en'}
    for res in src.res_roots():
        for f in src.files:
            if not f.startswith(res) or not ships(f):
                continue
            m = re.match(re.escape(res) + r'([a-z]+)-(.+)/', f)
            if not m:
                continue
            folder, qual = m.group(1), m.group(2)
            if folder not in ('values', 'layout', 'xml', 'drawable', 'mipmap', 'raw', 'menu', 'anim'):
                continue
            lang = None
            for tok in qual.split('-'):
                if tok.startswith('b+'):
                    lang = tok[2:]
                    break
                if re.fullmatch(r'[a-z]{2,3}', tok):
                    lang = tok
                    break
                if re.fullmatch(r'v\d+', tok) or re.fullmatch(r'sw\d+dp', tok) or tok in (
                        'night', 'land', 'port', 'small', 'normal', 'large', 'xlarge', 'hdpi',
                        'mdpi', 'xhdpi', 'xxhdpi', 'xxxhdpi', 'ldpi', 'anydpi', 'nodpi',
                        'tvdpi', 'long', 'notlong', 'round', 'notround', 'ldrtl', 'ldltr'):
                    continue
                break
            if lang and lang not in allowed:
                bad.append((f, 0, 'locale folder "%s-%s"' % (folder, qual)))
    if bad:
        rep.add('locales', 'fail', bad, 'only Arabic and English may exist in the source')
    else:
        rep.add('locales', 'pass', note='source carries Arabic and English only')


def rule_locales_apk(app, rep, apk, aapt2):
    if not apk:
        rep.add('locales_apk', 'skip', note='no --apk given')
        return
    langs = apk_locales(apk)
    if langs is None:
        rep.add('locales_apk', 'fail',
                [(apk, 0, 'could not read resources.arsc; the packaged locales are unknown')])
        return
    allowed = {'ar', 'en'}
    extra = sorted(langs - allowed)
    if extra:
        shown = ', '.join(extra[:25]) + (' (+%d more)' % (len(extra) - 25) if len(extra) > 25 else '')
        rep.add('locales_apk', 'fail',
                [(apk, 0, 'APK ships %d locale(s) beyond Arabic and English: %s. Fix: add '
                          'androidResources { localeFilters += listOf("ar", "en") } to the app '
                          'module (or resConfigs "ar", "en" on AGP 8 and older).'
                          % (len(extra), shown))],
                'the packaged APK must carry Arabic and English only')
    else:
        missing = allowed - langs
        rep.add('locales_apk', 'pass',
                note='APK carries Arabic and English only' +
                     (' (no %s resources found)' % ', '.join(sorted(missing)) if missing else ''))



LOCALE_FILTER_LINE = re.compile(r'(localeFilters|resConfigs)')
LOCALE_TOKEN = re.compile(r'"([a-z]{2,3}(?:-r[A-Z]{2})?)"|\'([a-z]{2,3}(?:-r[A-Z]{2})?)\'')
FIX_HINT = ('Fix: androidResources { localeFilters += listOf("ar", "en") } in the app module\'s '
            'build.gradle.kts (resConfigs "ar", "en" on AGP 8 and older)')


LOCALE_QUALIFIER = re.compile(r'^[a-z]{2,3}(?:-r[A-Z]{2})?$')
NON_LOCALE_QUALIFIERS = {
    'ldpi', 'mdpi', 'hdpi', 'xhdpi', 'xxhdpi', 'xxxhdpi', 'tvdpi', 'anydpi', 'nodpi',
    'small', 'normal', 'large', 'xlarge', 'long', 'notlong', 'round', 'notround',
    'land', 'port', 'car', 'desk', 'television', 'watch', 'appliance', 'vrheadset',
    'night', 'notnight', 'ldrtl', 'ldltr', 'finger', 'notouch', 'stylus',
}
AGP_CONFLICT = ('When localeFilters are specified, resourceConfigurations cannot include locale '
                'qualifiers')



def strip_comments(text):
    """Blank out // and /* */ comments, keeping every offset and line break intact.

    A comment that mentions localeFilters is not a filter, and a commented-out one is not
    a filter either. Offsets are preserved so reported line numbers still point at the code.
    """
    out = list(text)
    i, n, quote = 0, len(text), None
    while i < n:
        c = text[i]
        if quote:
            if c == '\\' and i + 1 < n:
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ('"', "'"):
            quote = c
            i += 1
            continue
        if c == '/' and i + 1 < n and text[i + 1] == '/':
            while i < n and text[i] != '\n':
                out[i] = ' '
                i += 1
            continue
        if c == '/' and i + 1 < n and text[i + 1] == '*':
            j = text.find('*/', i + 2)
            j = n if j < 0 else j + 2
            while i < j:
                if text[i] != '\n':
                    out[i] = ' '
                i += 1
            continue
        i += 1
    return ''.join(out)


def _gradle_tokens(text, keyword):
    """Quoted tokens assigned to a gradle property, in either the block or the list form."""
    toks = set()
    for m in re.finditer(keyword + r'[^\n]{0,80}?[\[\(]([^\]\)]{0,400})[\]\)]', text):
        for q in re.finditer(r'["\']([A-Za-z0-9\-]{2,9})["\']', m.group(1)):
            toks.add(q.group(1))
    for line in text.splitlines():
        if keyword in line and not re.search(r'[\[\(]', line):
            for q in re.finditer(r'["\']([A-Za-z0-9\-]{2,9})["\']', line):
                toks.add(q.group(1))
    return toks


def _locale_qualifiers(tokens):
    return {t for t in tokens
            if LOCALE_QUALIFIER.match(t) and t.lower() not in NON_LOCALE_QUALIFIERS}


def rule_locale_filter(src, app, rep):
    """A tree with no locale filter ships every locale its dependencies carry.

    Two spellings exist: `localeFilters` (current) and `resourceConfigurations`/`resConfigs`
    (older, still valid on its own). AGP 9.5.3 refuses a build that has both, with a locale
    qualifier in resourceConfigurations, so a tree carrying both is a build that cannot start.
    """
    lf_sites = []          # (file, line) where localeFilters appears
    rc_sites = []          # (file, line) where resourceConfigurations/resConfigs appears
    lf_langs = set()
    rc_langs = set()
    for f in src.files:
        if not f.endswith(('build.gradle', 'build.gradle.kts')):
            continue
        if '/build/' in f:
            continue
        # a vendored sub-project's filter says nothing about what our app packages
        if re.search(r'(^|/)(third_party|libs|vendor|libraries)/', f):
            continue
        text = strip_comments(src.read(f))
        for i, line in enumerate(text.splitlines(), 1):
            if 'localeFilters' in line:
                lf_sites.append((f, i))
                lf_langs |= {m.group(1) or m.group(2) for m in LOCALE_TOKEN.finditer(line)}
            if re.search(r'resourceConfigurations|resConfigs', line):
                rc_sites.append((f, i))
        rc_langs |= _gradle_tokens(text, r'resourceConfigurations')
        rc_langs |= _gradle_tokens(text, r'resConfigs')
    rc_langs = _locale_qualifiers(rc_langs)

    # both spellings present and resourceConfigurations carries locale qualifiers: the build
    # fails before it produces anything, so the gate fails first with AGP's own words
    if lf_sites and rc_langs:
        f, i = rc_sites[0] if rc_sites else lf_sites[0]
        rep.add('locale_filter', 'fail',
                [(f, i, 'localeFilters and resourceConfigurations are both present and '
                         'resourceConfigurations lists %s. AGP refuses this: "%s". Fix: drop the '
                         'locale qualifiers from resourceConfigurations and keep localeFilters as '
                         'the one place the locale list lives.'
                  % (', '.join(sorted(rc_langs)), AGP_CONFLICT))],
                'a tree cannot carry both localeFilters and resourceConfigurations locales')
        return

    if not lf_sites and not rc_sites:
        rep.add('locale_filter', 'fail',
                [('app/build.gradle.kts', 0,
                  'no locale filter anywhere in the tree, so the APK will carry every locale its '
                  'dependencies ship. ' + FIX_HINT)],
                'a locale filter must be present so the APK carries Arabic and English only')
        return

    langs = lf_langs or rc_langs
    spelling = 'localeFilters' if lf_sites else 'resourceConfigurations'
    f, i = lf_sites[0] if lf_sites else rc_sites[0]
    want = {'ar', 'en'}
    if langs != want:
        missing = sorted(want - langs)
        extra = sorted(langs - want)
        bits = []
        if missing:
            bits.append('missing %s' % ', '.join(missing))
        if extra:
            bits.append('extra %s' % ', '.join(extra))
        rep.add('locale_filter', 'fail',
                [(f, i, 'locale filter (%s) lists %s (%s); it must be exactly ar and en. %s'
                  % (spelling, sorted(langs) or 'nothing', '; '.join(bits), FIX_HINT))],
                'the locale filter must name Arabic and English only')
    else:
        note = 'filter present at %s:%d (%s, ar+en)' % (f, i, spelling)
        if rc_sites and not lf_sites:
            note += ' - the older spelling, which still filters the APK correctly'
        rep.add('locale_filter', 'pass', note=note)



def rule_locale_config(src, app, rep):
    """generateLocaleConfig needs its own input file, and refuses a hand-written one.

    AGP's automatic per-app language support reads res/resources.properties at build time.
    Without it the build dies at extractDebugSupportedLocales with "No resources.properties
    file found". With a hand-written LocaleConfig it fails the other way: the docs are
    explicit that the two cannot both be present.
    """
    gen_sites = []
    for f in src.files:
        if not f.endswith(('build.gradle', 'build.gradle.kts')) or '/build/' in f:
            continue
        if re.search(r'(^|/)(third_party|libs|vendor|libraries)/', f):
            continue
        text = strip_comments(src.read(f))
        # only AGP's own androidResources block counts: some trees define a plugin
        # property of the same name (Shizuku's build has generateRes/generateLocaleConfig
        # in its own extension), and that is a different switch entirely
        for m in re.finditer(r'androidResources\s*\{', text):
            depth, i = 0, m.end() - 1
            while i < len(text):
                if text[i] == '{':
                    depth += 1
                elif text[i] == '}':
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            block = text[m.end():i]
            for bm in re.finditer(r'generateLocaleConfig\s*(?:=\s*true|\btrue\b)', block):
                line_no = text.count('\n', 0, m.end() + bm.start()) + 1
                gen_sites.append((f, line_no))
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r'androidResources\.generateLocaleConfig\s*(?:=\s*true|\btrue\b)', line):
                gen_sites.append((f, i))
    if not gen_sites:
        rep.add('locale_config', 'pass', note='generateLocaleConfig is not used')
        return

    manual = [f for f in src.files if re.search(r'res/xml/locales_config\.xml$', f)]
    for m in src.manifests():
        try:
            if 'android:localeConfig' in src.read(m):
                manual.append(m)
        except OSError:
            pass
    if manual:
        f, i = gen_sites[0]
        rep.add('locale_config', 'fail',
                [(f, i, 'generateLocaleConfig is on and %s is a hand-written LocaleConfig. AGP '
                         'fails the build when automatic per-app language support is on and a '
                         'LocaleConfig file exists. Fix: delete the hand-written LocaleConfig, or '
                         'turn generateLocaleConfig off and keep the file.' % manual[0])],
                'automatic locale config and a hand-written LocaleConfig cannot both exist')
        return

    props = [f for f in src.files if f.endswith('res/resources.properties')]
    if not props:
        f, i = gen_sites[0]
        rep.add('locale_config', 'fail',
                [(f, i, 'generateLocaleConfig is on but there is no res/resources.properties, so '
                         'the build fails at :app:extractDebugSupportedLocales with "No '
                         'resources.properties file found". Fix: drop generateLocaleConfig - '
                         'localeFilters alone is what the locale filter needs - or add '
                         'app/src/main/res/resources.properties with unqualifiedResLocale=en.')],
                'generateLocaleConfig needs res/resources.properties')
        return
    f, i = gen_sites[0]
    rep.add('locale_config', 'pass',
            note='generateLocaleConfig at %s:%d with %s' % (f, i, props[0]))

LIB_STRING_PREFIXES = ('exo_', 'mtrl_', 'nnf_')   # ExoPlayer, Material, NoNonsense-FilePicker


def _module_of(res):
    return re.sub(r'/src/main/res/?$', '', res)


def is_library_string(name, res, src):
    """A dependency's own string, in a library module's res root.

    Only the Arabic rule consults this. Everything else - hardcoded text, labels,
    accessibility, links - still checks every file, because a dependency's layout can
    still put English on our screen.

    A prefixed name inside the app module's own res is *ours*: the repair agent copies a
    library layout in and translates it, and that copy has to pass like any other. When a
    module cannot be identified either way, it is treated as ours and checked.
    """
    if not name.startswith(LIB_STRING_PREFIXES):
        return False
    mod = _module_of(res)
    for gradle in ('build.gradle', 'build.gradle.kts'):
        path = (mod + '/' + gradle) if mod else gradle
        if path not in src.files:
            continue
        try:
            text = src.read(path)
        except OSError:
            continue
        if re.search(r'applicationId', text):
            return False                       # the app module: our file
        if re.search(r'com\.android\.library|android-library|library\(', text):
            return True                        # a library module: the dependency's file
    if re.search(r'(^|/)(libs|third_party|vendor|libraries)/', mod + '/'):
        return True
    return False                               # unknown: check it, do not skip



# ---------------------------------------------------------------- locale reachability
LOCALE_FOLDER = re.compile(r'^(values|drawable|mipmap|layout|xml|raw|menu|anim)-(.+)$')
NON_LOCALE_TOKENS = {
    'night', 'notnight', 'land', 'port', 'car', 'desk', 'television', 'watch', 'appliance',
    'vrheadset', 'small', 'normal', 'large', 'xlarge', 'long', 'notlong', 'round', 'notround',
    'ldrtl', 'ldltr', 'finger', 'notouch', 'stylus', 'keysexposed', 'keyshidden', 'keyssoft',
    'nokeys', 'qwerty', '12key', 'dpad', 'trackball', 'wheel', 'nonav', 'anydpi', 'nodpi',
    'ldpi', 'mdpi', 'hdpi', 'tvdpi', 'xhdpi', 'xxhdpi', 'xxxhdpi',
}


def locale_of_qualifier(qual):
    """'ar-rSA' -> 'ar-SA', 'b+sr+Latn' -> 'sr', 'night' -> None."""
    for tok in qual.split('-'):
        low = tok.lower()
        if tok.startswith('b+'):
            parts = tok[2:].split('+')
            if parts and re.fullmatch(r'[a-z]{2,3}', parts[0].lower()):
                out = parts[0].lower()
                if len(parts) > 2 and re.fullmatch(r'[A-Za-z]{2}', parts[2]):
                    out += '-' + parts[2].upper()
                return out
            return None
        if low in NON_LOCALE_TOKENS or re.fullmatch(r'v\d+|sw\d+dp|w\d+dp|h\d+dp|\d+dpi', low):
            continue
        if tok in ('r',):
            continue
        if tok.startswith('r') and re.fullmatch(r'r[A-Z]{2}', tok) and len(tok) == 3:
            continue                      # region that belongs to a language we have not seen
        if re.fullmatch(r'[a-z]{2,3}', tok):
            lang = tok
            rest = qual.split(tok, 1)[1] if tok in qual else ''
            m = re.search(r'-r([A-Z]{2})', qual)
            return lang + ('-' + m.group(1) if m else '')
        break
    return None


def shipped_locales(src):
    """language -> set of locale qualifiers the tree actually ships in its res folders."""
    out = {}
    for res in src.res_roots():
        for f in src.files:
            if not f.startswith(res):
                continue
            folder = f[len(res):].split('/', 1)[0]
            m = LOCALE_FOLDER.match(folder)
            if not m:
                continue
            loc = locale_of_qualifier(m.group(2))
            if not loc:
                continue
            out.setdefault(loc.split('-')[0], set()).add(loc)
    return out


def offered_locales(src, app):
    """(locales the app claims, where that claim comes from)."""
    cfg = [f for f in src.files if f.endswith('res/xml/locales_config.xml')]
    for f in cfg:
        try:
            text = src.read(f)
        except OSError:
            continue
        names = re.findall(r'android:name="([A-Za-z]{2,3}(?:-[A-Za-z]{2,4})?)"', text)
        if names:
            return sorted({n.replace('_', '-') for n in names}), f
    explicit = getattr(app, 'offered_locales', None) if app is not None else None
    if explicit:
        return sorted(explicit), 'the allowlist'
    return ['ar', 'en'], 'the allowlist default'


def locale_resolves(offered, shipped_by_lang):
    """A language folder serves every region; a region folder serves only its own."""
    lang, _, region = offered.partition('-')
    have = shipped_by_lang.get(lang, set())
    if not have:
        return False
    if lang in have:                      # values-ar serves ar and ar-EG alike
        return True
    return bool(region) and ('%s-%s' % (lang, region.upper())) in have


def default_is_arabic(src):
    """Is the app's default values/ folder written in Arabic?

    Ahmed's own shape: a default-Arabic values/ with values-en/ beside it is a complete app, and
    an "ar" offer is answered by the default folder.
    """
    arabic = latin = 0
    for res in src.res_roots():
        for f in src.files:
            if not f.startswith(res + 'values/') or not f.endswith('.xml') or not ships(f):
                continue
            try:
                text = src.read(f)
            except OSError:
                continue
            arabic += len(re.findall(r'[\u0600-\u06FF]', text))
            latin += len(re.findall(r'[A-Za-z]', text))
    return arabic > latin


def rule_locale_reachability(src, app, rep):
    """A language the app ships must be reachable, and a locale it claims must resolve.

    Morphe manager shipped its Arabic in values-ar-rSA while its picker offered and stored plain
    "ar". Every English string had an Arabic value, so the Arabic rule passed - in a folder the
    device never resolved, and the app fell back to English on an ar-EG phone.

    The line is about claims, not about languages:
    1. Arabic shipped only in region folders is always a failure. No claim is needed - every app of
       his is an Arabic app and plain "ar" is the setting the device actually holds.
    2. Any other language shipped only in region folders fails only when the app itself claims that
       language (locales_config.xml, or offered_locales in the allowlist). An app carrying AOSP's
       region-split Bengali or Ukrainian because that is how upstream ships it has promised nobody
       plain Bengali, so falling back is ordinary Android behaviour. That case is reported as a note
       in the output, never as a failure.
    3. A locale the app claims that no folder can answer is a failure.
    """
    shipped = shipped_locales(src)
    default_ar = default_is_arabic(src)
    plain = {lang for lang, locs in shipped.items() if lang in locs}
    if default_ar:
        plain.add('ar')

    # A claim means something the app actually publishes. The allowlist default ["ar", "en"] is not a
    # claim by the app: an app with no locales_config and no offered_locales has promised nobody a
    # picker, and a missing Arabic folder is the Arabic rule's finding, not this rule's.
    explicit = getattr(app, 'offered_locales', None) if app is not None else None
    cfg = [f for f in src.files if f.endswith('res/xml/locales_config.xml')]
    offered, source = (None, None)
    if cfg or explicit:
        offered, source = offered_locales(src, app)
    claimed = {loc.partition('-')[0] for loc in (offered or [])}

    bad = []
    unclaimed = []
    flagged = set()
    for lang, locs in sorted(shipped.items()):
        if lang in plain:
            continue
        if lang == 'ar' or lang in claimed:
            flagged.add(lang)
            bad.append(('res/', 0,
                        '"%s" is shipped only as %s. A region folder answers only that region, so a '
                        'device set to plain "%s" or to another region of it falls back to the default '
                        'strings. Fix: add values-%s (a plain language folder answers every region).'
                        % (lang, ', '.join(sorted(locs)), lang, lang)))
        else:
            unclaimed.append('%s only as %s' % (lang, ', '.join(sorted(locs))))

    if offered:
        for loc in offered:
            lang, _, region = loc.partition('-')
            if lang == 'en' or lang in plain or lang in flagged:
                continue
            have = shipped.get(lang, set())
            if region and ('%s-%s' % (lang, region.upper())) in have:
                continue
            bad.append(('res/', 0,
                        'the app claims "%s" (%s) but ships %s, so nothing answers it.'
                        % (loc, source,
                           ', '.join(sorted(have)) if have else 'no %s resources at all' % lang)))

    note = 'ships %s%s' % (
        ', '.join(sorted(q for v in shipped.values() for q in v)) or 'no locale folders',
        '; default values/ is Arabic' if default_ar else '')
    if offered:
        note += '; claims %s (%s)' % (', '.join(offered), source)
    if unclaimed:
        note += ('; note, not a failure: %s, and the app claims no plain language for them - that is '
                 'how upstream ships them, so the fallback is ordinary Android behaviour'
                 % ', '.join(unclaimed))
    if bad:
        rep.add('locale_reachability', 'fail', bad, note)
    else:
        rep.add('locale_reachability', 'pass', note=note)

def rule_arabic(src, app, rep):
    viol = []
    total = 0
    missing_total = 0
    offered, _ = offered_locales(src, app)
    arabic_folders = {'values-ar', 'values-b+ar'}
    for loc in offered:
        if loc.startswith('ar-'):
            reg = loc.split('-', 1)[1]
            arabic_folders.add('values-ar-r' + reg)
            arabic_folders.add('values-b+ar+' + reg)
    for res in src.res_roots():
        if not any(f.startswith(res + 'values/') and ships(f) for f in src.files):
            continue
        base = parse_strings(src, res)
        ar = parse_arabic(src, res, arabic_folders)
        missing = []
        for name, (value, translatable) in base.items():
            if not translatable:
                continue
            if not re.search(r'[A-Za-z\u0600-\u06FF]', value or ''):
                continue
            total += 1
            if (ar.get(name) or '').strip():
                continue
            # an app whose default locale is Arabic needs no values-ar: the string the user
            # reads on an Arabic device is the default one, and it is already Arabic.
            if re.search(r'[\u0600-\u06FF]', value or ''):
                continue
            # Ahmed keeps app names in English on purpose, so the name is not a gap.
            if name in ('app_name', 'application_name'):
                continue
            if is_library_string(name, res, src):
                continue
            if name not in app.arabic_missing_ok:
                missing.append(name)
        missing_total += len(missing)
        for name in missing[:200]:
            viol.append((res, 0, 'no Arabic value for "%s"' % name))
        if len(missing) > 200:
            viol.append((res, 0, '... and %d more missing Arabic strings' % (len(missing) - 200)))
    note = '%d translatable strings, %d without Arabic' % (total, missing_total)
    if viol:
        rep.add('arabic', 'fail', viol, note)
    else:
        rep.add('arabic', 'pass', note=note)


LAYOUT_ATTR = re.compile(
    r'android:(text|hint|contentDescription|title|summary|label)\s*=\s*"([^"]*)"')


def rule_hardcoded(src, app, rep):
    viol = []
    for f in src.files:
        if not re.search(r'/res/layout[^/]*/.*\.xml$', f) or not ships(f):
            continue
        text = src.read(f)
        for i, line in enumerate(text.splitlines(), 1):
            for m in LAYOUT_ATTR.finditer(line):
                value = m.group(2)
                if is_english_literal(value) and not any(a in value for a in app.hardcoded_ok):
                    viol.append((f, i, 'layout text "%s"' % value[:60]))
    code_patterns = [
        (re.compile(r'\.setText\(\s*"([^"]{2,})"'), 'setText'),
        (re.compile(r'\.setTitle\(\s*"([^"]{2,})"'), 'setTitle'),
        (re.compile(r'\.setMessage\(\s*"([^"]{2,})"'), 'setMessage'),
        (re.compile(r'\.setSummary\(\s*"([^"]{2,})"'), 'setSummary'),
        (re.compile(r'\.setPositiveButton\(\s*"([^"]{2,})"'), 'dialog button'),
        (re.compile(r'\.setNegativeButton\(\s*"([^"]{2,})"'), 'dialog button'),
        (re.compile(r'Toast\.makeText\([^,]+,\s*"([^"]{2,})"'), 'toast'),
        (re.compile(r'\bText\(\s*"([^"]{2,})"'), 'Compose Text'),
    ]
    for f in src.by_ext({'.kt', '.java'}):
        if not ships(f) or TEST_PATH.search(f):
            continue
        text = src.read(f)
        preview = _preview_lines(text)
        for i, line in enumerate(text.splitlines(), 1):
            if 'strings.xml' in line or i in preview:
                continue
            for rx, label in code_patterns:
                for m in rx.finditer(line):
                    value = m.group(1)
                    if is_english_literal(value) and not any(a in value for a in app.hardcoded_ok):
                        viol.append((f, i, '%s "%s"' % (label, value[:60])))
    if viol:
        rep.add('hardcoded', 'fail', viol, 'user-facing English written in layouts or code')
    else:
        rep.add('hardcoded', 'pass')


def strip_xml_comments(text):
    """Blank <!-- --> blocks, keeping every newline so line numbers still line up."""
    out, i, n = [], 0, len(text)
    inside = False
    while i < n:
        if not inside and text.startswith('<!--', i):
            inside = True
            out.append('    ')
            i += 4
            continue
        if inside and text.startswith('-->', i):
            inside = False
            out.append('   ')
            i += 3
            continue
        ch = text[i]
        out.append(ch if (ch == '\n' or not inside) else ' ')
        i += 1
    return ''.join(out)


def strip_plain(text):
    """Blank // and /* */ comments and string literals for .dart and similar C-like files."""
    out, i, n, state = [], 0, len(text), None
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ''
        if state is None:
            if c == '/' and nxt == '/':
                state = 'line'; out.append('  '); i += 2; continue
            if c == '/' and nxt == '*':
                state = 'block'; out.append('  '); i += 2; continue
            if c == '"' or c == "'":
                state = c; out.append(' '); i += 1; continue
            out.append(c); i += 1; continue
        if state == 'line':
            out.append('\n' if c == '\n' else ' '); state = None if c == '\n' else state; i += 1; continue
        if state == 'block':
            if c == '*' and nxt == '/':
                state = None; out.append('  '); i += 2; continue
            out.append('\n' if c == '\n' else ' '); i += 1; continue
        if c == '\\':
            out.append('  '); i += 2; continue
        if c == state:
            state = None
        out.append('\n' if c == '\n' else ' '); i += 1; continue
    return ''.join(out)


# A declaration is not a call: "void printStackTrace(PrintStream s) {" defines the method.
DECL = re.compile(r'\b(?:void|String|boolean|int|public|private|protected|internal|static|'
                  r'final|override|synchronized)\b[^;{=]*\b(?:println|printStackTrace)\s*\(')
# Paths that can never reach a release APK: unit and instrumentation tests, the debug
# source set (a component gallery, not shipped), and sample/template modules that are never
# built into the app, and CI smoke-test helper modules under ci/ that are built only for
# instrumentation runs. Every rule except secrets skips these; secrets must not, because a key
# committed in a test or a sample is still a committed key.
NON_SHIPPED = re.compile(r'(^|/)src/(?:test|androidTest\w*|testFixtures|debug)/'
                         r'|(^|/)samples/'
                         r'|(^|/)ci/'
                         r'|(^|/)preview/')                      # compose preview source set
LOG_SKIP_PATH = re.compile(r'sun/security/Debug|Test\.(?:kt|java|dart)$')


def ships(rel):
    return not NON_SHIPPED.search(rel)
PEM = re.compile(r'-----BEGIN|-----END')


def rule_logs(src, app, rep):
    viol = []
    for f in src.by_ext({'.kt', '.java', '.dart'}):
        if any(a in f for a in app.logs_allow):
            continue
        if LOG_SKIP_PATH.search(f) or not ships(f):
            continue
        raw = src.read(f)
        text = stripped(src, f) if f.endswith(('.kt', '.java')) else strip_plain(raw)
        raw_lines = raw.splitlines()
        for i, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            rl = raw_lines[i - 1] if i - 1 < len(raw_lines) else ''
            if PEM.search(rl):
                continue                      # writing PEM markers into a request is a feature
            if DECL.search(line):
                continue                      # a method declaration, not a call
            hit = None
            if re.search(r'\bLog\.[vdiew]\s*\(|\bLog\.wtf\s*\(', line):
                hit = 'android.util.Log call'
            elif re.search(r'\bSystem\.(?:out|err)\.print(?:ln)?\s*\(', line):
                hit = 'System.out/err call'
            elif re.search(r'\bTimber\.[a-z]\s*\(', line):
                hit = 'Timber call'
            elif re.search(r'\bXLog\.[a-z]\s*\(', line):
                hit = 'XLog call'
            elif re.search(r'\.printStackTrace\s*\(\s*\)', line):
                hit = 'printStackTrace() call'
            elif re.search(r'(?<![\w.])println\s*\(', line):
                hit = 'println call'
            if hit:
                viol.append((f, i, hit))
    if viol:
        rep.add('logs', 'fail', viol, 'no log calls in code: Log.*, System.out/err, '
                'printStackTrace(), println(), Timber')
    elif app.logs_why:
        rep.add('logs', 'pass', None,
                'allowed with a reason: ' + '; '.join(f'{k} ({v})' for k, v in app.logs_why.items()))
    else:
        rep.add('logs', 'pass')


def rule_nonnull(src, app, rep):
    viol = []
    allow_files = set()
    allow_sites = set()
    for a in app.nonnull_allow:
        if ':' in a:
            allow_sites.add(a)
        else:
            allow_files.add(a)
    for f in src.by_ext({'.kt'}):
        if f in allow_files or not ships(f):
            continue
        text = stripped(src, f)
        for i, line in enumerate(text.splitlines(), 1):
            if '!!' in line and '%s:%d' % (f, i) not in allow_sites:
                viol.append((f, i, 'non-null assertion "!!"'))
    if viol:
        rep.add('nonnull', 'advice', viol, 'no "!!" outside reviewed, allow-listed sites')
    else:
        rep.add('nonnull', 'pass')


def manifest_permissions(src, manifest):
    text = src.read(manifest)
    perms = []
    for m in re.finditer(r'<uses-permission(?:-sdk-23)?\b[^>]*>', text, re.S):
        tag = m.group(0)
        if 'tools:node="remove"' in tag or 'tools:node=\'remove\'' in tag:
            continue
        nm = re.search(r'android:name="([^"]+)"', tag)
        if nm:
            perms.append(nm.group(1))
    return sorted(set(perms))


def rule_permissions(src, app, rep):
    manifest = src.app_manifest()
    if not manifest:
        rep.add('permissions', 'fail', [(src.root, 0, 'no AndroidManifest.xml found')])
        return
    perms = manifest_permissions(src, manifest)
    if app.permissions is None:
        rep.add('permissions', 'skip', note='allowlist has no permission list yet; manifest has %d: %s'
                % (len(perms), ', '.join(p.split('.')[-1] for p in perms)))
        return
    # an entry is a bare permission, or {"permission": ..., "why": ...}
    allowed = set(e['permission'] if isinstance(e, dict) else e for e in app.permissions)
    extra = [p for p in perms if p not in allowed]
    missing = [p for p in allowed if p not in perms]
    viol = [(manifest, 0, 'permission not on the allowlist: %s' % p) for p in extra]
    if viol:
        rep.add('permissions', 'fail', viol,
                '%d declared, %d allowed' % (len(perms), len(allowed)))
    else:
        note = '%d declared, all allow-listed' % len(perms)
        if missing:
            note += '; allow-listed but absent: ' + ', '.join(p.split('.')[-1] for p in missing)
        whys = [e for e in app.permissions if isinstance(e, dict)]
        if whys:
            note += ' (' + '; '.join('%s: %s' % (e['permission'].split('.')[-1], e.get('why', '')) for e in whys) + ')'
        rep.add('permissions', 'pass', note=note)


def rule_internet(src, app, rep):
    manifest = src.app_manifest()
    if not manifest:
        rep.add('internet', 'skip', note='no manifest')
        return
    has = 'android.permission.INTERNET' in manifest_permissions(src, manifest)
    if has and not app.internet:
        rep.add('internet', 'fail', [(manifest, 0, 'INTERNET permission on an app that must be offline')])
    elif has:
        rep.add('internet', 'pass', note='INTERNET allowed for this app')
    else:
        rep.add('internet', 'pass', note='no INTERNET permission')


def rule_notification(src, app, rep):
    manifest = src.app_manifest()
    if not manifest:
        rep.add('notification', 'skip', note='no manifest')
        return
    viol = []
    perms = manifest_permissions(src, manifest)
    if 'android.permission.POST_NOTIFICATIONS' in perms and app.notification != 'allowed':
        viol.append((manifest, 0, 'POST_NOTIFICATIONS requested'))
    for f in src.by_ext({'.kt', '.java'}):
        if not ships(f):
            continue
        text = src.read(f)
        for i, line in enumerate(text.splitlines(), 1):
            if 'POST_NOTIFICATIONS' in line and app.notification != 'allowed':
                viol.append((f, i, 'notification permission in code'))
    if viol:
        rep.add('notification', 'fail', viol, 'notification permission is allowed only for the apps on the list')
    else:
        rep.add('notification', 'pass')


def rule_trackers(src, app, rep):
    viol = []
    for f in src.files:
        low = f.lower()
        if any(t in low for t in app.trackers_allow if isinstance(t, str)):
            continue
        if low.endswith('google-services.json') or low.endswith('googleservice-info.plist'):
            viol.append((f, 0, 'analytics config file'))
    for f in src.by_ext({'.gradle', '.kts', '.toml', '.properties'}):
        if not ships(f):
            continue
        text = src.read(f).lower()
        for i, line in enumerate(text.splitlines(), 1):
            if not re.search(r'(implementation|api\(|compileOnly|runtimeOnly|classpath|kapt|ksp|id\()', line):
                continue
            for word in TRACKER_WORDS:
                if word in line:
                    viol.append((f, i, 'tracker dependency: %s' % word))
                    break
    for f in src.by_ext({'.xml'}):
        if not f.endswith('AndroidManifest.xml'):
            continue
        text = src.read(f)
        for i, line in enumerate(text.splitlines(), 1):
            for word in TRACKER_MANIFEST:
                if word in line:
                    viol.append((f, i, 'tracker in manifest: %s' % word))
                    break
    for f in src.by_ext(set(CODE_EXT)):
        text = src.read(f)
        for m in re.finditer(r'AIza[0-9A-Za-z_\-]{35}', text):
            line_no = line_of(text, m.start())
            if line_allowed(app.trackers_allow, f, line_no):
                continue
            viol.append((f, line_no, 'Google API key'))
    if viol:
        rep.add('trackers', 'fail', viol, 'no analytics, crash reporting or ad SDKs')
    else:
        rep.add('trackers', 'pass')


# A link is only a finding where he can meet it: in code that ships, or in a string that shipped
# code actually reads. A URL in gradle.properties, a licence file, a vendored .js bundle or the docs
# folder reaches nobody, and flagging it buries the ones that do.
NOT_A_LINK_SOURCE = re.compile(
    r'(^|/)(build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.properties|'
    r'gradle-wrapper\.properties|docs?/|assets/|licenses?/|[^/]*LICENSE[^/]*|'
    r'[^/]*\.(md|sh|yml|yaml|py|txt|cfg|js|html|json|pro)$)', re.I)


def _referenced_string_names(src):
    """Every resource name shipped code names, so a URL in a dead string is not a link."""
    names = set()
    for f in src.by_ext({'.kt', '.java', '.xml'}):
        if not ships(f):
            continue
        text = src.read(f)
        names.update(re.findall(r'R\.string\.([A-Za-z0-9_]+)', text))
        names.update(re.findall(r'@string/([A-Za-z0-9_]+)', text))
    return names


def rule_links(src, app, rep):
    viol = []
    referenced = _referenced_string_names(src)
    for f in src.by_ext(set(CODE_EXT)):
        if f.endswith(('.md', '.sh', '.yml', '.yaml', '.py', '.txt', '.cfg')):
            continue
        if not ships(f) or re.search(r'Test\.(kt|java|dart)$', f):
            continue
        if NOT_A_LINK_SOURCE.search(f):
            continue
        # a URL inside a values string counts only when shipped code reads that string
        if re.search(r'/res/values[^/]*/', f):
            name = None
            for i, line in enumerate(src.read(f).splitlines(), 1):
                m = re.search(r'<string name="([^"]+)"[^>]*>([^<]*)</string>', line)
                if m and re.search(r'https?://', m.group(2)):
                    name = m.group(1)
                    if name not in referenced:
                        continue
                    for u in re.finditer(r'https?://[^\s"\'<>)\]]+', m.group(2)):
                        url = u.group(0)
                        if '$' in url or not re.search(r'[A-Za-z0-9]', url.split('://', 1)[1]):
                            continue
                        if any(noise in url for noise in LINK_NOISE):
                            continue
                        if any(allow in url for allow in app.links_allow):
                            continue
                        viol.append((f, i, url[:120]))
            continue
        raw_text = src.read(f)
        text = strip_xml_comments(raw_text) if f.endswith('.xml') else raw_text
        for i, line in enumerate(text.splitlines(), 1):
            stripped = line.strip()
            # comments are references, not links a user can tap
            if stripped.startswith(('//', '*', '/*', '#', '<!--', ';')):
                continue
            # build tooling: maven repositories, plugin portals, SDK downloads
            if re.search(r'maven|google\(\)|jitpack|gradlePluginPortal|repositories\s*\{|'
                         r'downloadUrl|classpath|distributionUrl', line):
                continue
            if 'xmlns' in line and 'http' in line:
                continue
            for m in re.finditer(r'https?://[^\s"\'<>)\]]+', line):
                url = m.group(0)
                # a scheme with nothing addressable after it is not a link: "http://," in a
                # protocol list, or a bare "https://" in a prompt string
                if '$' in url or not re.search(r'[A-Za-z0-9]', url.split('://', 1)[1]):
                    continue
                if any(noise in url for noise in LINK_NOISE):
                    continue
                if any(allow in url for allow in app.links_allow):
                    continue
                viol.append((f, i, url[:120]))
    if viol:
        rep.add('links', 'fail', viol, 'no http/https links except the allow-listed ones')
    elif app.links_why:
        rep.add('links', 'pass', None,
                'allowed with a reason: ' + '; '.join(f'{k} ({v})' for k, v in app.links_why.items()))
    else:
        rep.add('links', 'pass')


def rule_updates(src, app, rep):
    viol = []
    for f in src.by_ext({'.kt', '.java', '.xml', '.gradle', '.kts', '.dart'}):
        if not ships(f) or re.search(r'(audit|gate|removal|check_source|gate_source)', f, re.I):
            continue
        text = src.read(f)
        for i, line in enumerate(text.splitlines(), 1):
            if any(a in line for a in app.updates_allow):
                continue
            for rx, label in UPDATE_PATTERNS:
                if rx.search(line):
                    viol.append((f, i, label))
                    break
    if viol:
        rep.add('updates', 'fail', viol, 'no self-update code or store links')
    else:
        rep.add('updates', 'pass')



def line_allowed(entries, path, line):
    """Exact line-level allow: "path:line" or {"path","line","reason"}.

    Deliberately exact - a path-only entry never matches here, so an allow can never
    silence a whole file. Path fragments without a line number keep working for the
    file-level tracker check, which is a different question.
    """
    for e in entries or []:
        if isinstance(e, dict):
            p_, ln = e.get('path'), e.get('line')
            try:
                ln = int(ln)
            except (TypeError, ValueError):
                continue
        else:
            s_ = str(e)
            head, sep, tail = s_.rpartition(':')
            if not sep or not tail.isdigit():
                continue
            p_, ln = head, int(tail)
        if ln != line:
            continue
        if path == p_ or path.endswith('/' + p_):
            return True
    return False

def rule_secrets(src, app, rep):
    viol = []
    # a key file can never be allow-listed: removing it is the only fix
    allow = [a for a in app.secrets_allow
             if not re.search(r'\.(jks|keystore|bks|p12|pfx)$', a, re.I)]
    assets = {k: v for k, v in (app.keystore_assets or {}).items() if (v or '').strip()}
    for f in src.files:
        if SECRET_FILE.search(f):
            # one narrow exception: a keystore shipped in assets as a feature, named
            # by its exact path with a written reason. Everything else still fails.
            if '/assets/' in f and any(f == k or f.endswith('/' + k) for k in assets):
                continue
            if any(a in f for a in allow):
                continue
            # a .pem/.crt/.cer is only a secret when it holds a private key. A certificate or a
            # CA trust bundle is public material the app needs, not signing material.
            if re.search(r'\.(pem|crt|cer)$', f, re.I) and 'PRIVATE KEY' not in src.read(f):
                continue
            viol.append((f, 0, 'signing material or key file in the source'))
    for f in src.by_ext({'.gradle', '.kts', '.properties', '.toml', '.json', '.xml', '.yml', '.yaml', '.kt', '.java', '.py', '.txt', '.cfg'}):
        text = src.read(f)
        for i, line in enumerate(text.splitlines(), 1):
            # line-level only: a path-only entry must never silence a file's secrets.
            # a trackers_allow "path:line" entry covers the same exact line here, so one
            # documented exemption clears both the tracker and the secrets check for a key.
            if line_allowed(app.secrets_allow, f, i) or line_allowed(app.trackers_allow, f, i):
                continue
            for rx, label in SECRET_CONTENT:
                if not rx.search(line):
                    continue
                if label == 'private key block':
                    # a tool that loads keys carries the header inside a regex or a format string.
                    # A real key has base64 material on the next lines.
                    tail = '\n'.join(text.splitlines()[i:i + 3])
                    if not re.search(r'[A-Za-z0-9+/=]{20,}', tail):
                        continue
                viol.append((f, i, label))
            m = PASSWORD_LINE.match(line)
            if m:
                value = m.group(2).strip()
                # only a bare quoted string is a committed password; anything read from a
                # properties file, a gradle property or the environment is not.
                if re.fullmatch(r'"[^"]+"|\'[^\']+\'', value):
                    viol.append((f, i, '%s set to a literal' % m.group(1)))
    if viol:
        rep.add('secrets', 'fail', viol, 'no keystore, signing password or API key in the source')
    else:
        rep.add('secrets', 'pass')


def rule_secrets_apk(app, rep, apk):
    if not apk:
        rep.add('secrets_apk', 'skip', note='no --apk given')
        return
    import zipfile
    viol = []
    # the same narrow exception as the source rule: a keystore shipped in assets as a
    # feature, named by its exact path in keystore_assets with a reason. The allowlist
    # entry is a repo path (app/src/main/assets/debug.keystore); the APK entry is
    # assets/debug.keystore, so the entry must end with the APK path.
    assets = {k: v for k, v in (app.keystore_assets or {}).items() if (v or '').strip()}
    try:
        with zipfile.ZipFile(apk) as zf:
            for info in zf.infolist():
                name = info.filename
                if not SECRET_FILE.search(name):
                    continue
                if name.startswith('assets/') and any(
                        k == name or k.endswith('/' + name) for k in assets):
                    continue
                if re.search(r'\.(pem|crt|cer)$', name, re.I):
                    # only a private key is a secret; a certificate or a CA bundle is public
                    try:
                        body = zf.read(name).decode('utf-8', 'replace')
                    except Exception:
                        body = ''
                    if 'PRIVATE KEY' not in body:
                        continue
                viol.append((apk, 0, 'key material in the APK: %s' % name))
    except (OSError, zipfile.BadZipFile) as exc:
        rep.add('secrets_apk', 'fail', [(apk, 0, 'cannot read APK: %s' % exc)])
        return
    if viol:
        rep.add('secrets_apk', 'fail', viol)
    else:
        rep.add('secrets_apk', 'pass')


# The rule is about one thing: the app checking its own signature against a pinned value,
# which is what warns about a re-signed build. Reading other packages' signatures, comparing
# an installed package with a candidate APK before install, verifying a downloaded pack or
# plugin, or inspecting an APK the user opened, is a feature and must pass.
# Only explicit forms count as "this app". A bare `packageName` is usually a parameter
# naming some other app (AppOpsEngine.loadAppDetails(context, packageName) is exactly that).
OWN_PACKAGE = re.compile(r'getPackageInfo\s*\(\s*(?:[^,()]*getPackageName\(\s*\)'
                         r'|[^,()]*(?:context|ctx|activity|applicationContext|requireContext\(\)'
                         r'|requireActivity\(\)|getContext\(\))\.packageName'
                         r'|[^,()]*\bthis\.packageName)')
SIG_READ = re.compile(r'GET_SIGNATURES|GET_SIGNING_CERTIFICATES|\bsignatures\b|\bsigningInfo\b|'
                      r'apkContentsSigners|signatureHash|checkSignature|verifySignature')
PINNED_CERT = re.compile(r'"(?:MII[A-Za-z0-9+/=]{20,})"')
HASH_LITERAL = re.compile(r'"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){15,}"|"[0-9A-Fa-f]{40,}"')


def rule_sigcheck(src, app, rep):
    viol = []
    allow = app.sigcheck_allow or {}
    for f in src.by_ext({'.kt', '.java'}):
        if not ships(f) or re.search(r'apksig|V4Scheme|V2Scheme|V3Scheme', f):
            continue
        text = src.read(f)
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            hit = None
            if OWN_PACKAGE.search(line) and SIG_READ.search(line):
                hit = 'signature read of the app\'s own package'
            elif OWN_PACKAGE.search(line):
                window = ' '.join(lines[i - 1:i + 2])
                if SIG_READ.search(window):
                    hit = 'signature read of the app\'s own package'
            if not hit and PINNED_CERT.search(line) and SIG_READ.search(' '.join(lines[max(0, i - 3):i + 2])):
                hit = 'pinned certificate compared with a signature'
            if not hit and HASH_LITERAL.search(line) and re.search(r'signature|sha-?256|cert', line, re.I):
                hit = 'pinned hash compared with a signature'
            if hit:
                key = '%s:%d' % (f, i)
                if key in allow or f in allow:
                    continue
                viol.append((f, i, hit))
    if viol:
        rep.add('sigcheck', 'fail', viol, 'no check of the app\'s own signature against a pinned value')
    else:
        rep.add('sigcheck', 'pass')


def rule_lint(src, app, rep, lint_xml):
    if not lint_xml:
        rep.add('lint', 'skip', note='pass --lint-xml from the build to check it')
        return
    try:
        root = ET.parse(lint_xml).getroot()
    except (OSError, ET.ParseError) as exc:
        rep.add('lint', 'fail', [(lint_xml, 0, 'cannot read lint report: %s' % exc)])
        return
    errors, warnings = [], []
    for issue in root.iter('issue'):
        sev = issue.get('severity')
        loc = issue.find('location')
        path = loc.get('file') if loc is not None else ''
        line = int(loc.get('line', 0)) if loc is not None and loc.get('line', '').isdigit() else 0
        entry = (path, line, '%s: %s' % (issue.get('id'), issue.get('message', '')[:120]))
        if sev == 'Error' or sev == 'Fatal':
            errors.append(entry)
        elif sev == 'Warning':
            warnings.append(entry)
    if errors:
        rep.add('lint', 'fail', errors, '%d warnings reported, not suppressed' % len(warnings))
    else:
        rep.add('lint', 'pass', note='0 errors, %d warnings reported' % len(warnings))


TEXTY = ('TextView', 'AppCompatTextView', 'MaterialTextView', 'MaterialButton',
         'AppCompatButton', 'Button', 'EditText', 'TextInputEditText', 'Switch',
         'MaterialSwitch', 'CheckBox', 'RadioButton')


def subtree_label(el):
    """True when this view, or anything under it, carries something a screen reader can read.

    A clickable row whose title TextView is filled by an adapter has no static text, but the
    text view is there and carries an id: the label exists at bind time. A clickable frame
    with only an icon and nothing else has no label anywhere and stays a finding.
    """
    if el.attrib.get(ANDROID_NS + 'contentDescription'):
        return True
    if el.attrib.get(ANDROID_NS + 'text') or el.attrib.get(ANDROID_NS + 'hint'):
        return True
    if el.attrib.get(TOOLS_NS + 'text'):
        return True
    tag = el.tag.split('}')[-1]
    if tag in TEXTY and el.attrib.get(ANDROID_NS + 'id'):
        return True
    for child in el:
        if subtree_label(child):
            return True
    return False


def rule_a11y(src, app, rep):
    viol = []
    for f in src.files:
        if not re.search(r'/res/layout[^/]*/.*\.xml$', f) or not ships(f):
            continue
        try:
            root = ET.fromstring(src.read(f))
        except ET.ParseError:
            continue
        for el in root.iter():
            tag = el.tag.split('}')[-1]
            attrs = el.attrib
            clickable = attrs.get(ANDROID_NS + 'clickable') == 'true' or ANDROID_NS + 'onClick' in attrs
            icon = tag in ('ImageButton',) or (tag == 'ImageView' and clickable)
            if not clickable and not icon:
                continue
            if attrs.get(TOOLS_NS + 'ignore') and 'ContentDescription' in attrs.get(TOOLS_NS + 'ignore', ''):
                continue
            if attrs.get(ANDROID_NS + 'importantForAccessibility') == 'no':
                continue
            if subtree_label(el):
                continue
            viol.append((f, 0, '<%s> clickable with nothing readable in it' % tag))
    for f in src.by_ext({'.kt'}):
        if not ships(f):
            continue
        raw = src.read(f)
        if 'Icon(' not in raw:
            continue
        text = stripped(src, f)
        for m in re.finditer(r'\bIcon\s*\(', text):
            start = m.end()
            depth, i = 1, start
            while i < len(text) and depth:
                if text[i] == '(':
                    depth += 1
                elif text[i] == ')':
                    depth -= 1
                i += 1
            block = raw[start:i]
            if 'contentDescription' in block:
                continue
            args = split_args(block)
            if len(args) >= 2:      # Icon(image, contentDescription) - named, or null = decorative
                continue
            line = line_of(text, m.start())
            if any('%s:%d' % (f, line) in a or a in f for a in app.a11y_allow):
                continue
            viol.append((f, line, 'Icon( without contentDescription'))
    if viol:
        rep.add('a11y', 'fail', viol, 'every clickable control carries a label, its own or one in its subtree')
    else:
        rep.add('a11y', 'pass')


# ---------------------------------------------------------------- runner


def tree_source_count(src):
    """How many Kotlin/Java files a source tree actually holds."""
    n = 0
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in ('.git', 'build', 'node_modules')]
        for name in files:
            if name.endswith(('.kt', '.java')):
                n += 1
    return n


def archive_source_count(path):
    """How many Kotlin/Java files an archive holds, or None if unreadable.

    The same directories the tree walk ignores are ignored here. An archive that ships a
    build/ tree with generated sources would otherwise look larger than the tree it
    produced, and the guard would refuse a complete extraction - a guard that lies is
    worse than no guard.
    """
    import zipfile
    skip = ('.git', 'build', 'node_modules')
    try:
        with zipfile.ZipFile(path) as zf:
            n = 0
            for name in zf.namelist():
                if not name.endswith(('.kt', '.java')):
                    continue
                if any(part in skip for part in name.split('/')[:-1]):
                    continue
                n += 1
            return n
    except Exception:
        return None

def tree_application_id(src):
    """The applicationId declared by the app module of a source tree, or None."""
    import glob as _glob
    cands = []
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in ('.git', 'build', 'node_modules')]
        for name in files:
            if name in ('build.gradle', 'build.gradle.kts'):
                cands.append(os.path.join(root, name))
        if len(cands) > 60:
            break
    # the app module's own build file wins: a tree can carry sub-projects (an embedded
    # scrcpy server, a helper module) that declare their own applicationId, and walking
    # in directory order used to return the sub-project's id and call the tree wrong
    cands.sort(key=lambda q: (os.path.dirname(q) != os.path.join(src, 'app'),
                              os.path.dirname(q).count(os.sep), q))
    for path in cands:
        try:
            with open(path, encoding='utf-8', errors='replace') as fh:
                text = fh.read()
        except OSError:
            continue
        m = re.search(r'applicationId\s*=?\s*"([^"]+)"', text)
        if m:
            return m.group(1)
    return None


def load_allowlist(path):
    with open(path, 'r', encoding='utf-8') as fh:
        data = json.load(fh)
    apps = {}
    for key, entry in data.get('apps', {}).items():
        apps[key] = App(key, entry)
    return data, apps


def default_allowlist():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(here, 'rules-allowlist.json')



# ---------------------------------------------------------------- rules from the one-off scripts

TEST_PATH = re.compile(r'(^|/)(src/(test|androidTest)/|[^/]*Tests?\.(kt|java)$)')
BRANDS = {'github', 'shizuku', 'termux', 'lspatch', 'aapt2', 'f-droid', 'fdroid', 'xapk', 'apks',
          'adb', 'magisk', 'vlc', 'newpipe', 'aurora', 'netforce', 'pyrunner', 'shizutools',
          'shizukuplus', 'openhub', 'fluffy', 'canta', 'tensorims', 'turbo ims', 'ashell',
          'zte', 'm3u', 'amaradio', 'shelter', 'mdpc', 'zipxtract', 'morphe', 'termux:api',
          'android', 'google', 'microsoft', 'pdf', 'http', 'https', 'utf-8', 'json', 'xml'}
TECH_TOKEN = re.compile(r'^(com|org|io|net)\.[a-z0-9_.]+$|^[A-Z0-9_.\-]{2,12}$|^%[0-9]*[$]?[sd]$')
ARRAY_EXEMPT_NAMES = {'language_entries', 'language_values'}


def _res_folders(f):
    """(folder name, is base values) for a res path, or (None, None)."""
    m = re.search(r'(?:^|/)res/(values[^/]*)/', f)
    return (m.group(1), m.group(1) == 'values') if m else (None, None)


def _array_item_is_prose(item):
    """Whether an array item is words a user reads, rather than a value the app uses."""
    s = (item or '').strip()
    if not s or s.startswith('@') or TECH_TOKEN.match(s):
        return False
    if re.search(r'\d', s) and ' ' not in s:
        return False                      # 720p, Windows-1251, UTF-8, 100%
    return bool(re.search(r'[A-Za-z\u0600-\u06FF]{2,}', s))


def rule_string_arrays_arabic(src, app, rep):
    """Every string-array and plurals the app shows must exist in Arabic too.

    AMARadio shipped weekdays and actions_station_link with no Arabic array at all: the screen
    was Arabic and those rows were English, and the strings rule never looked at arrays.
    """
    base, ar = {}, {}
    for f in src.files:
        folder, is_base = _res_folders(f)
        if not folder or not f.endswith('.xml') or not ships(f):
            continue
        if folder not in ('values', 'values-ar', 'values-b+ar'):
            continue
        try:
            root = ET.fromstring(src.read(f))
        except ET.ParseError:
            continue
        for el in root:
            name = el.get('name')
            if not name or el.tag not in ('string-array', 'plurals'):
                continue
            # translatable="false" is the app saying this array is not language-dependent:
            # Aurora's star ratings and vending version lists are exactly that
            if el.get('translatable') == 'false':
                continue
            if 'MissingTranslation' in (el.get(TOOLS_NS + 'ignore') or ''):
                continue
            items = [''.join(i.itertext()).strip() for i in el]
            (base if folder == 'values' else ar)[name] = (el.tag, items)
    viol = []
    for name, (tag, items) in sorted(base.items()):
        if name in ar or name in ARRAY_EXEMPT_NAMES:
            continue
        if any(a in name for a in app.arabic_missing_ok):
            continue
        if items and all(i.startswith('@') for i in items if i):
            continue                          # references resolve in the reader's locale
        words = [i for i in items if _array_item_is_prose(i)]
        if not words:
            continue                          # numbers, sizes, technical values
        viol.append(('res/values', 0, '%s "%s" has no Arabic definition in values-ar'
                     % (tag, name)))
    if viol:
        rep.add('string_arrays_arabic', 'fail', viol,
                'arrays and plurals need Arabic, not only plain strings')
    else:
        rep.add('string_arrays_arabic', 'pass')


def _preview_lines(text):
    """Line numbers that sit inside a @Preview function."""
    out = set()
    for m in re.finditer(r'@Preview\b', text):
        end = text.find('\n}\n', m.end())
        start_line = text.count('\n', 0, m.start()) + 1
        end_line = text.count('\n', 0, end if end > 0 else len(text)) + 1
        out.update(range(start_line, end_line + 2))
    return out


def rule_content_description(src, app, rep):
    """contentDescription must be a string resource, never English written in place.

    The Language Selector shipped seven English literals - "app icon", "Back arrow", "Search
    icon" - so TalkBack read English inside an Arabic screen. For a blind user that is the
    whole interface, which makes this the worst of the English leaks.
    """
    viol = []
    for f in src.files:
        if not re.search(r'/res/layout[^/]*/.*\.xml$', f) or not ships(f):
            continue
        for i, line in enumerate(src.read(f).splitlines(), 1):
            for m in re.finditer(r'android:contentDescription\s*=\s*"([^"]*)"', line):
                value = m.group(1).strip()
                if not value or value.startswith('@') or value.startswith('?') or value == '@null':
                    continue
                if not re.search(r'[A-Za-z]{2,}', value):
                    continue
                if any(a in value for a in app.hardcoded_ok) or value.lower() in BRANDS:
                    continue
                viol.append((f, i, 'layout contentDescription "%s"' % value[:50]))
    for f in src.by_ext({'.kt', '.java'}):
        if not ships(f) or TEST_PATH.search(f):
            continue
        text = src.read(f)
        preview = _preview_lines(text)
        for i, line in enumerate(text.splitlines(), 1):
            if i in preview:
                continue
            for m in re.finditer(r'contentDescription\s*=\s*"([^"]{2,})"', line):
                value = m.group(1)
                if '$' in value or '{' in value:
                    continue          # an interpolation resolves to a resource at runtime
                if not re.search(r'[A-Za-z]{2,}', value):
                    continue
                if any(a in value for a in app.hardcoded_ok) or value.strip().lower() in BRANDS:
                    continue
                viol.append((f, i, 'contentDescription "%s"' % value[:50]))
    if viol:
        rep.add('content_description', 'fail', viol,
                'every contentDescription is a string resource, so a screen reader hears Arabic')
    else:
        rep.add('content_description', 'pass')


def rule_dead_preferences(src, app, rep):
    """A preference XML nothing reads is a leftover. Advisory: it costs nothing at runtime."""
    code = '\n'.join(src.read(f) for f in src.by_ext({'.kt', '.java'}))
    out = []
    for f in src.files:
        if not re.search(r'/res/xml/[^/]*\.xml$', f) or not ships(f):
            continue
        text = src.read(f)
        if '<Preference' not in text:
            continue
        stem = os.path.basename(f)[:-4]
        if re.search(r'R\.xml\.%s\b' % re.escape(stem), code):
            continue                          # a settings framework reads the whole file
        keys = re.findall(r'android:key="([^"]+)"', text)
        if not keys:
            continue
        unreferenced = [k for k in keys if k not in code]
        if len(unreferenced) == len(keys):
            out.append((f, 0, '%d preference key(s) no code reads: %s'
                        % (len(keys), ', '.join(keys[:6]))))
    if out:
        rep.add('dead_preferences', 'advice', out, 'leftover preference XML; nothing reads it')
    else:
        rep.add('dead_preferences', 'pass')


def rule_unreachable_activities(src, app, rep):
    """An activity with no way in is either dead code or opened dynamically. Advisory only:
    MP Manager's 46 hits are all opened through a registry, so this is a prompt to look."""
    manifest = src.app_manifest()
    if not manifest:
        rep.add('unreachable_activities', 'skip', note='no manifest')
        return
    import xml.etree.ElementTree as ET2
    try:
        root = ET2.fromstring(src.read(manifest))
    except ET2.ParseError:
        rep.add('unreachable_activities', 'skip', note='manifest does not parse')
        return
    A = '{http://schemas.android.com/apk/res/android}'
    code = '\n'.join(src.read(f) for f in src.by_ext({'.kt', '.java'}))
    res_text = '\n'.join(src.read(f) for f in src.files
                          if f.endswith('.xml') and '/res/xml/' in f)
    out = []
    for el in root.iter('activity'):
        name = el.get(A + 'name') or ''
        if not name:
            continue
        has_filter = any(True for _ in el.iter('intent-filter'))
        if has_filter:
            continue
        short = name.split('.')[-1]
        own = [f for f in src.files if f.endswith(('.kt', '.java')) and short in f]
        if not own:
            continue
        body = '\n'.join(src.read(f) for f in src.files
                          if f.endswith(('.kt', '.java')) and f not in own)
        if short in body or short in res_text or '"%s"' % short in body:
            continue
        out.append((manifest, 0, '%s has no intent-filter and nothing references it' % short))
    if out:
        rep.add('unreachable_activities', 'advice', out,
                'no path to these activities in the code; check before calling them dead')
    else:
        rep.add('unreachable_activities', 'pass')


def _dex_descriptors(apk):
    import zipfile
    names = set()
    try:
        with zipfile.ZipFile(apk) as zf:
            for n in zf.namelist():
                if not re.match(r'classes\d*\.dex$', n):
                    continue
                data = zf.read(n)
                for m in re.finditer(rb'L[A-Za-z0-9_/$]{6,};', data):
                    names.add(m.group(0).decode('ascii', 'replace'))
    except (OSError, zipfile.BadZipFile):
        return None
    return names


def rule_exported_components(app, rep, apk, aapt2):
    """A component exported with no permission can be opened by any app on the phone.

    Blocking only when the component's class is not in the shipped code: that combination is a
    crash dialog waiting for anyone who taps it. Otherwise it is reported and left to judgement.
    """
    comps = apk_components(apk, aapt2)
    if comps is None:
        rep.add('exported_components', 'skip', note='no --apk or no --aapt2')
        return
    dex = _dex_descriptors(apk)
    if dex is None:
        rep.add('exported_components', 'skip', note='cannot read the dex')
        return
    hard, soft = [], []
    for name, comp in sorted(comps.items()):
        if comp['tag'] == 'provider' or comp.get('permission'):
            continue
        if comp.get('exported') is not True or comp.get('launcher') or comp.get('tile'):
            continue
        descriptor = 'L%s;' % name.replace('.', '/')
        if descriptor not in dex:
            hard.append((apk, 0, '%s (%s) is exported, has no permission, and its class is not in '
                                  'the shipped code' % (name, comp['tag'])))
        else:
            soft.append((apk, 0, '%s (%s) is exported with no android:permission' % (name, comp['tag'])))
    if hard:
        rep.add('exported_components', 'fail', hard + soft,
                'exported without a permission; the first ones are also missing from the dex')
    elif soft:
        rep.add('exported_components', 'advice', soft,
                'exported without a permission; any app on the phone can open these')
    else:
        rep.add('exported_components', 'pass')


RULE_ORDER = ['xml_wellformed', 'launcher_exception', 'locales', 'locale_reachability', 'locale_filter', 'locale_config', 'locales_apk', 'locale_config_apk', 'arabic', 'string_arrays_arabic', 'hardcoded', 'content_description', 'logs',
              'nonnull', 'internet', 'trackers', 'links', 'updates', 'secrets', 'secrets_apk',
              'sigcheck', 'permissions', 'notification', 'lint', 'a11y',
              'exported_components', 'dead_preferences', 'unreachable_activities',
              'change_list_claims']


# ---------------------------------------------------------------- change-list claims

# A release note may only claim a removal that has been checked on the artifact. The claims file
# is that claim, made machine-readable, and it is checked against the bytes that will be published
# rather than against the tree they came from: tonight two apps had a clean APK and a repository
# that still carried the code the note said was deleted.
CLAIM_KINDS = {
    'source_commit',        # the source zip's git-archive comment equals the commit the tag names
    'manifest_exported',    # a component is not exported without a permission
    'component_absent',
    'component_present',
    'strings_absent',
    'strings_present',
    'dex_no_refs',
    'class_absent',
    'class_present',
    'url_absent',
    'url_present',
}
# Implemented now. A kind that is declared but not implemented is UNVERIFIABLE, which fails the
# release: the schema may describe tomorrow's checks, but nothing passes on a promise.
CLAIM_IMPLEMENTED = {'source_commit', 'manifest_exported'}
CLAIM_ID = re.compile(r'^[a-z0-9][a-z0-9-]{2,60}$')
REMOVAL_WORDS = ('اتشال', 'اتشعر', 'اتحذف', 'removed', 'deleted', 'no longer', 'بقى من غير')


def load_claims(path):
    """Read and validate a claims file. Raises SystemExit with the reason when it is unusable."""
    try:
        with open(path, encoding='utf-8') as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SystemExit('claims file unreadable: %s (%s)' % (path, exc))
    for key in ('schema', 'app', 'tag', 'version_code', 'version_name', 'source', 'claims'):
        if key not in data:
            raise SystemExit('claims file %s has no "%s"' % (path, key))
    if data['schema'] != 1:
        raise SystemExit('claims file %s: unsupported schema %r' % (path, data['schema']))
    if not isinstance(data['claims'], list) or not data['claims']:
        raise SystemExit('claims file %s: "claims" must be a non-empty list' % path)
    seen = set()
    for c in data['claims']:
        if not isinstance(c, dict):
            raise SystemExit('claims file %s: a claim is not an object' % path)
        cid = c.get('id')
        if not isinstance(cid, str) or not CLAIM_ID.match(cid):
            raise SystemExit('claims file %s: bad claim id %r' % (path, cid))
        if cid in seen:
            raise SystemExit('claims file %s: duplicate claim id %s' % (path, cid))
        seen.add(cid)
        if c.get('kind') not in CLAIM_KINDS:
            raise SystemExit('claims file %s: claim %s has unknown kind %r'
                             % (path, cid, c.get('kind')))
    src = data['source']
    if not isinstance(src, dict) or 'zip' not in src:
        raise SystemExit('claims file %s: "source" needs the zip asset name' % path)
    return data


def zip_commit(archive):
    """The commit a git-archive zip was made from, or None when it carries no comment."""
    import zipfile
    try:
        with zipfile.ZipFile(archive) as zf:
            comment = zf.comment
    except (OSError, zipfile.BadZipFile):
        return None
    text = comment.decode('ascii', 'replace').strip()
    if re.fullmatch(r'[0-9a-fA-F]{40}', text):
        return text.lower()
    return None


def apk_components(apk, aapt2):
    """{component name: {tag, exported, permission, launcher, tile}} from the binary manifest.

    Read through aapt2, the same tool the APK locale rule uses, so no compiled-XML reader of our
    own has to be right about a format that changes.
    """
    if not (apk and aapt2 and os.path.exists(aapt2)):
        return None
    proc = subprocess.run([aapt2, 'dump', 'xmltree', '--file', 'AndroidManifest.xml', apk],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        return None
    out, cur = {}, None
    for line in proc.stdout.splitlines():
        m = re.match(r'\s*E: (activity|activity-alias|service|receiver|provider)\b', line)
        if m:
            cur = {'tag': m.group(1), 'exported': None, 'permission': None,
                   'launcher': False, 'tile': False}
            continue
        if cur is None:
            continue
        if re.match(r'\s*E: ', line) and not re.search(r'\s*E: (activity|activity-alias|service|receiver|provider)\b', line):
            continue                      # a nested element carries no component attributes
        nm = re.search(r'android:name\(0x[0-9a-f]+\)="([^"]+)"', line)
        ex = re.search(r'android:exported\(0x[0-9a-f]+\)=(true|false)', line)
        pm = re.search(r'android:permission\(0x[0-9a-f]+\)="([^"]+)"', line)
        if ex:
            cur['exported'] = ex.group(1) == 'true'
        if pm:
            cur['permission'] = pm.group(1)
        if nm:
            value = nm.group(1)
            if value in ('android.intent.action.MAIN', 'android.intent.category.LAUNCHER'):
                cur['launcher'] = True
            elif value == 'android.service.quicksettings.action.QS_TILE':
                cur['tile'] = True
            elif 'name' not in cur:
                cur['name'] = value
                out[value] = cur
    return {k: v for k, v in out.items() if 'name' in v}


def claim_source_commit(claim, archive, tag_commit):
    if not archive:
        return 'unverifiable', 'no --archive given, so the source zip cannot be read'
    if not tag_commit:
        return 'unverifiable', 'no --tag-commit given, so there is nothing to compare against'
    got = zip_commit(archive)
    if not got:
        return 'fail', ('the source zip carries no git-archive comment, so it is not a git archive '
                        'of any commit (built by hand or repacked)')
    if got != tag_commit.lower():
        return 'fail', ('the source zip was made from commit %s but the tag points at %s'
                        % (got, tag_commit.lower()))
    return 'pass', 'the source zip is the tagged commit %s' % got


def claim_manifest_exported(claim, apk, aapt2):
    name = claim.get('name')
    if not name:
        return 'fail', 'the claim names no component'
    comps = apk_components(apk, aapt2)
    if comps is None:
        return 'unverifiable', 'no --apk or no --aapt2, so the binary manifest cannot be read'
    targets = list(comps.items()) if name == '*' else [(name, comps.get(name))]
    bad, checked = [], 0
    for cname, comp in targets:
        if comp is None or comp['tag'] == 'provider':
            continue
        checked += 1
        if comp.get('exported') is not True or comp.get('permission'):
            continue
        if comp.get('launcher') or comp.get('tile'):
            continue
        bad.append('%s (%s)' % (cname, comp['tag']))
    if not checked:
        return 'unverifiable', ('the component %s is not in the APK manifest' % name
                                if name != '*' else 'no components found in the manifest')
    if bad:
        return 'fail', ('exported with no android:permission, and not a launcher or a system tile: '
                        + ', '.join(sorted(bad)))
    return 'pass', '%d component(s) checked; none exported without a permission' % checked


def rule_change_list_claims(rep, claims, apk, archive, tag_commit, aapt2):
    """Check a release's claims against the artifact that is about to be published."""
    if claims is None:
        return
    lines = []
    failed = unverifiable = 0
    if apk and aapt2 and os.path.exists(aapt2):
        proc = subprocess.run([aapt2, 'dump', 'badging', apk], capture_output=True, text=True)
        m = re.search(r"versionCode='(\d+)'", proc.stdout)
        n = re.search(r"versionName='([^']*)'", proc.stdout)
        got_code = int(m.group(1)) if m else None
        got_name = n.group(1) if n else None
        if got_code is None or got_name is None:
            lines.append(('version', 'version', 'unverifiable', 'the APK version could not be read'))
            unverifiable += 1
        elif got_code != claims['version_code'] or got_name != claims['version_name']:
            lines.append(('version', 'version', 'fail',
                          'the APK is %s/%s but the claims file says %s/%s'
                          % (got_code, got_name, claims['version_code'], claims['version_name'])))
            failed += 1
        else:
            lines.append(('version', 'version', 'pass',
                          'the APK is %s/%s as claimed' % (got_code, got_name)))
    else:
        lines.append(('version', 'version', 'unverifiable', 'no --apk or no --aapt2'))
        unverifiable += 1

    for claim in claims['claims']:
        cid, kind = claim['id'], claim['kind']
        if kind not in CLAIM_IMPLEMENTED:
            verdict, why = 'unverifiable', 'kind %s is not implemented yet' % kind
        elif kind == 'source_commit':
            verdict, why = claim_source_commit(claim, archive, tag_commit)
        else:
            verdict, why = claim_manifest_exported(claim, apk, aapt2)
        lines.append((cid, kind, verdict, why))
        if verdict == 'fail':
            failed += 1
        elif verdict == 'unverifiable':
            unverifiable += 1

    viol = [(claims['source'].get('zip', 'claims'), 0, '%s: %s - %s' % (cid, verdict, why))
            for cid, kind, verdict, why in lines if verdict != 'pass']
    note = ('%d claim(s): %d passed, %d failed, %d unverifiable'
            % (len(lines), len(lines) - failed - unverifiable, failed, unverifiable))
    if failed or unverifiable:
        rep.add('change_list_claims', 'fail', viol, note)
    else:
        rep.add('change_list_claims', 'pass', note=note)
    rep.claim_lines = lines


def run(app, source, apk, aapt2, lint_xml, max_report, quiet=False,
        claims=None, archive=None, tag_commit=None):
    rep = Report()
    rep.source_files = tree_source_count(source)
    src = Source(source)
    rule_xml_wellformed(src, app, rep)
    rule_launcher_exception(src, app, rep)
    rule_locales_source(src, app, rep)
    rule_locale_reachability(src, app, rep)
    rule_locales_apk(app, rep, apk, aapt2)
    rule_locale_config_apk(src, app, rep, apk)
    rule_locale_filter(src, app, rep)
    rule_locale_config(src, app, rep)
    rule_arabic(src, app, rep)
    rule_hardcoded(src, app, rep)
    rule_logs(src, app, rep)
    rule_nonnull(src, app, rep)
    rule_internet(src, app, rep)
    rule_trackers(src, app, rep)
    rule_links(src, app, rep)
    rule_updates(src, app, rep)
    rule_secrets(src, app, rep)
    rule_secrets_apk(app, rep, apk)
    rule_sigcheck(src, app, rep)
    rule_permissions(src, app, rep)
    rule_notification(src, app, rep)
    rule_lint(src, app, rep, lint_xml)
    rule_a11y(src, app, rep)
    rule_string_arrays_arabic(src, app, rep)
    rule_content_description(src, app, rep)
    rule_exported_components(app, rep, apk, aapt2)
    rule_dead_preferences(src, app, rep)
    rule_unreachable_activities(src, app, rep)
    rule_change_list_claims(rep, claims, apk, archive, tag_commit, aapt2)
    if not quiet:
        print_app_report(app, rep, max_report)
    # a safety net: every rule gets a row even if a code path forgot to record one
    for rule in RULE_ORDER:
        if rule not in rep.rules:
            rep.add(rule, 'skip', note='rule did not report')
    return rep


def print_app_report(app, rep, max_report):
    print('')
    print('=' * 78)
    print('%s  (%s %s)' % (app.name, app.repo, app.version))
    print('=' * 78)
    # every rule that ran gets a row, including one added after this list was written:
    # a rule nobody can see in a passing report is a rule people stop trusting
    order = list(RULE_ORDER) + [r for r in rep.rules if r not in RULE_ORDER]
    for rule in order:
        if rule not in rep.rules:
            continue
        r = rep.rules[rule]
        mark = {'pass': 'PASS', 'fail': 'FAIL', 'skip': 'SKIP', 'advice': 'NOTE'}[r['status']]
        line = '  %-14s %-4s' % (rule, mark)
        if r['status'] in ('fail', 'advice'):
            line += ' %d violation(s)' % r['count']
        elif r['note']:
            line += ' ' + r['note']
        print(line)
        if r['status'] in ('fail', 'advice'):
            if r['note']:
                print('                 ' + r['note'])
            for path, ln, msg in r['violations'][:max_report]:
                where = '%s:%d' % (path, ln) if ln else path
                print('                 %s  %s' % (where, msg))
            if r['count'] > max_report:
                print('                 ... and %d more' % (r['count'] - max_report))
    for cid, kind, verdict, why in getattr(rep, 'claim_lines', []):
        print('  claim %-24s %-18s %-12s %s' % (cid, kind, verdict.upper(), why))
    failed = rep.failed()
    print('')
    if failed:
        print('RESULT: FAIL (%s)' % ', '.join(failed))
    else:
        print('RESULT: PASS')


def patch_only_tree(root):
    """(number of patch files, whether the tree carries an app manifest) under root."""
    patches = 0
    manifest = False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ('.git', '.gradle', 'build', 'node_modules')]
        for fn in filenames:
            if fn.endswith(('.patch', '.diff')):
                patches += 1
            elif fn == 'AndroidManifest.xml':
                manifest = True
    return patches, manifest


def main(argv):
    ap = argparse.ArgumentParser(description="Ahmed's rules gate for every app build.")
    ap.add_argument('--app', help='app key from the allowlist')
    ap.add_argument('--source', help='path to the source tree to check')
    ap.add_argument('--apk', help='built APK to check as well')
    ap.add_argument('--aapt2', help='path to aapt2, needed with --apk')
    ap.add_argument('--lint-xml', help='lint results XML produced by the build')
    ap.add_argument('--allowlist', default=None, help='path to rules-allowlist.json')
    ap.add_argument('--json', dest='json_out', help='write the machine-readable report here')
    ap.add_argument('--archive', help='source archive the tree came from; refuses a partial extraction')
    ap.add_argument('--list-apps', action='store_true', help='print the allowlist keys and exit')
    ap.add_argument('--claims', help='change-list claims file for this release')
    ap.add_argument('--tag-commit',
                    help='commit the release tag points at; source_commit compares the zip to it')
    ap.add_argument('--max-report', type=int, default=15, help='violations printed per rule')
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args(argv)

    allow_path = args.allowlist or default_allowlist()
    if not os.path.exists(allow_path):
        print('allowlist not found: %s' % allow_path, file=sys.stderr)
        return 2
    data, apps = load_allowlist(allow_path)

    if args.list_apps:
        for key in sorted(apps):
            a = apps[key]
            print('%-24s %-45s %s' % (key, a.repo, a.version))
        return 0

    if not args.app or not args.source:
        ap.print_help()
        return 2
    if args.app not in apps:
        print('unknown app "%s"; run --list-apps' % args.app, file=sys.stderr)
        return 2
    if not os.path.isdir(args.source):
        print('source tree not found: %s' % args.source, file=sys.stderr)
        return 2

    # identity guard: --app and --source are independent inputs, so a valid app name with
    # another app's tree used to run happily and report that app's numbers. If the allowlist
    # entry knows its applicationId, the tree must carry the same one.
    want = getattr(apps[args.app], 'application_id', None)
    if want:
        got = tree_application_id(args.source)
        if got and got != want:
            print('wrong source tree for "%s": expected applicationId %s, tree has %s (%s)'
                  % (args.app, want, got, args.source), file=sys.stderr)
            return 2
        if not got:
            print('warning: could not read applicationId from %s; identity not verified'
                  % args.source, file=sys.stderr)

    # patch-only guard: a release whose source zip carries the mods and not the app looks like a
    # source tree to every rule and passes them vacuously - nothing to read, nothing to fail.
    # Refuse it by name instead of reporting a green result about an app that was never opened.
    patches, has_manifest = patch_only_tree(args.source)
    if patches and not has_manifest:
        print('patch-only source tree: %s carries %d patch file(s) and no AndroidManifest.xml. '
              'This is the mod set, not the app; apply the patches and point --source at the applied '
              'tree. Nothing was checked.' % (args.source, patches), file=sys.stderr)
        return 2

    # completeness guard: an interrupted extraction leaves a tree that looks normal and
    # silently under-reports. Compare the tree against the archive it came from.
    if getattr(args, 'archive', None):
        want_n = archive_source_count(args.archive)
        got_n = tree_source_count(args.source)
        if want_n is not None and got_n != want_n:
            print('incomplete source tree: archive has %d Kotlin/Java files, tree has %d (%s). '
                  'Re-extract before reporting.' % (want_n, got_n, args.source), file=sys.stderr)
            return 2

    claims = load_claims(args.claims) if args.claims else None
    if claims is not None and claims['app'] != args.app:
        print('claims file %s is for app "%s", not "%s"' % (args.claims, claims['app'], args.app),
              file=sys.stderr)
        return 2
    rep = run(apps[args.app], args.source, args.apk, args.aapt2,
              args.lint_xml, args.max_report, args.quiet,
              claims=claims, archive=args.archive, tag_commit=args.tag_commit)

    if args.json_out:
        with open(args.json_out, 'w', encoding='utf-8') as fh:
            json.dump(rep.to_json(apps[args.app]), fh, ensure_ascii=False, indent=2)

    return 1 if rep.failed() else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
