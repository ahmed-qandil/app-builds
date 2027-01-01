#!/usr/bin/env python3
"""Source checks for the MDPC 7.3.0-ar5 tree (Compose app)."""
import sys, os, re, glob
import xml.etree.ElementTree as ET
root = sys.argv[1]
fails = []
def check(n, ok):
    print(('PASS  ' if ok else 'FAIL  ') + n)
    if not ok: fails.append(n)
def read(p): return open(os.path.join(root, p), encoding='utf-8').read()

g = read('app/build.gradle.kts')
check('versionName is 7.3.0-ar5', 'versionName = "7.3.0-ar5"' in g)
check('versionCode is 4304', int(re.search(r'versionCode = (\d+)', g).group(1)) == 4304)
check('the release build can be told to skip signing', 'project.hasProperty("unsignedBuild")' in g)

main = read('app/src/main/java/dev/mr2/dpc/MainActivity.kt')
# ar5: Ahmed approved asking for the notification permission once, on the first launch, and never
# again. This replaces the ar4 rule that the app must not ask at all.
check('the notification permission is requested from MainActivity', 'POST_NOTIFICATIONS' in main)
check('the request is a one-time RequestPermission launcher', 'ActivityResultContracts.RequestPermission' in main)
check('the request is guarded by the stored "already asked" flag', 'notificationPermissionAsked' in main)
check('the request is launched exactly once in the file', main.count('notificationPermissionLauncher.launch') == 1)
check('the request runs before the UI is built', main.index('requestNotificationPermissionOnce()') < main.index('setContent {'))
askers = [os.path.relpath(p, root) for p in glob.glob(os.path.join(root, 'app/src/main/java/**/*.kt'), recursive=True)
          if 'launch(Manifest.permission.POST_NOTIFICATIONS' in open(p, encoding='utf-8', errors='replace').read()
          or 'requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS' in open(p, encoding='utf-8', errors='replace').read()]
check('no other file asks for the notification permission (%s)' % ', '.join(sorted(askers)),
      sorted(askers) == ['app/src/main/java/dev/mr2/dpc/MainActivity.kt'])
check('the manifest still declares POST_NOTIFICATIONS',
      'android.permission.POST_NOTIFICATIONS' in read('app/src/main/AndroidManifest.xml'))
code = '\n'.join(open(p, encoding='utf-8', errors='replace').read()
                 for p in glob.glob(os.path.join(root, 'app/src/main/java/**/*.kt'), recursive=True))
check('the Key Pairs screen is gone from the source', 'KeyPairs' not in code)
v = read('app/src/main/res/values/strings.xml'); va = read('app/src/main/res/values-ar/strings.xml')
check('the key-pairs strings are gone', 'key_pairs' not in v and 'key_pairs' not in va)
check('the notification hash line is a resource', 'bugreport_shared_hash' in v and 'bugreport_shared_hash' in va)
check('the notification hash has Arabic', re.search(r'bugreport_shared_hash">[^<]*[\u0600-\u06FF]', va) is not None)
check('the bug-report row is still there (device-owner feature)', 'bug_report' in v)

keys = set(re.findall(r'<string name="([^"]+)"', v)); keys_ar = set(re.findall(r'<string name="([^"]+)"', va))
# Technical names that stay identical in Arabic (app name, protocol acronyms, OS ids).
KEEP_AS_IS = {'app_name', 'place_holder', 'api', 'dhizuku', 'shizuku', 'wifi', 'wifi_security_psk',
              'wifi_mode_dhcp', 'http', 'uid', 'vpn', 'nfc'}
missing = sorted(keys - keys_ar)
new_missing = [k for k in missing if k not in KEEP_AS_IS]
print('      not translated, kept as-is on purpose: %s' % ', '.join(missing) if missing else '      all keys translated')
check('every other string has an Arabic one (%d keys)' % len(keys), not new_missing)

# ar5: user_id is a label the user actually reads, so it is translated now.
check('user_id is translatable', 'name="user_id" translatable="false"' not in v)
check('user_id has an Arabic value', re.search(r'<string name="user_id">[^<]*[\u0600-\u06FF]', va) is not None)

# ar5: the language picker offers Arabic, English and "follow system" only.
settings = read('app/src/main/java/dev/mr2/dpc/Settings.kt')
check('the language picker is limited to Arabic and English',
      '.filter { it.lang == "ar" || it.lang == "en" }' in settings)
check('the language picker still offers follow-system', 'follow_system' in settings)

# ar5: the specialUse foreground services carry their subtype property.
man = read('app/src/main/AndroidManifest.xml')
check('PROPERTY_SPECIAL_USE_FGS_SUBTYPE is declared twice (TCPService and LockTaskService)',
      man.count('PROPERTY_SPECIAL_USE_FGS_SUBTYPE') == 2)

# ar5: no log code and no !! left in the app source.
logs = re.findall(r'\bLog\.[vdiew]\s*\(', code)
check('no Log calls in the app source', not logs)
bangs = [p for p in glob.glob(os.path.join(root, 'app/src/main/java/**/*.kt'), recursive=True)
         if '!!' in open(p, encoding='utf-8', errors='replace').read()]
check('no !! left in the app source', not bangs)
check('no android.util.Log import left', 'import android.util.Log' not in code)

# ar5: the signing keystore is not touched (Ahmed has not decided on it yet).
import hashlib
for jks in ('app/mdpc-arabic.jks', 'signing/mdpc-arabic.jks'):
    path = os.path.join(root, jks)
    ok = os.path.exists(path) and hashlib.sha256(open(path, 'rb').read()).hexdigest() == \
        '04cf5d5da5478ce44a33a7d8097222f8a843fbe0c63487a0c090aae9ec13b4b5'
    check('%s is byte-identical to the ar4 tree' % jks, ok)

dirs = {os.path.basename(os.path.dirname(p)) for p in glob.glob(os.path.join(root, 'app/src/main/res/values*/strings.xml'))}
check('UI translations are values + values-ar only (%s)' % ', '.join(sorted(dirs)), dirs == {'values', 'values-ar'})

layouts = glob.glob(os.path.join(root, 'app/src/main/res/layout*/*.xml'))
bad = []
for p in layouts:
    try: ET.parse(p)
    except Exception as e: bad.append('%s: %s' % (p, e))
check('XML parse: %d layout files' % len(layouts), not bad)
lit = re.compile(r'android:(text|hint)="(?![@?])[^"]*[A-Za-z]{2,}')
left = ['%s:%d' % (os.path.basename(p), i) for p in layouts
        for i, l in enumerate(open(p, encoding='utf-8'), 1) if lit.search(l)]
check('no English text written inside layouts', not left)
print('NOTE: this app is Jetpack Compose. Its screens are Kotlin composables, not XML layouts,')
print('      so the shared gate cannot see or label-check them; the checks above cover the XML')
print('      resources and the source only.')

print('\n%d failed' % len(fails))
if fails:
    print('SOURCE CHECK FAILED'); sys.exit(1)
print('SOURCE CHECK PASSED')
