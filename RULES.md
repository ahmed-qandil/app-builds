# rules_gate.py — Ahmed's rules, checked on every build

One script, Python 3, standard library only. It takes a source tree (and optionally the
built APK and the lint report) and fails when the app breaks one of Ahmed's rules. It
does not build anything and it does not change anything.

    python3 rules_gate.py --app termux --source /path/to/source
    python3 rules_gate.py --app termux --source tree --apk app.apk --aapt2 /opt/aapt2
    python3 rules_gate.py --app termux --source tree --lint-xml app/build/reports/lint-results.xml
    python3 rules_gate.py --list-apps
    python3 rules_gate.py --app termux --source tree --json /tmp/termux.json

Exit code 0 means every rule passed; 1 means at least one rule failed; 2 means bad usage.
`--max-report N` changes how many violations are printed per rule (default 15); the count
is always the full number.

## What it checks

| rule | what it fails on |
| --- | --- |
| locales | a `res/values-XX` (or layout/drawable/mipmap) folder for any language other than Arabic and English |
| locale_filter | no `localeFilters`/`resConfigs` anywhere in the tree, or one that does not list exactly `ar` and `en`. Without a filter the APK carries every locale its dependencies ship |
| locales_apk | a locale inside the APK other than Arabic and English. Reads `resources.arsc` directly, needs only `--apk` (no aapt2). Fails on the exact set and names every extra locale |
| arabic | a translatable string in `values/` with no Arabic value in `values-ar/` (per-app ignore list allowed) |
| hardcoded | user-facing English written into a layout attribute or into code (`setText("...")`, `Toast.makeText(..., "...")`, `Text("...")`) |
| logs | any `Log.*`, `Timber.*`, `println(`, `printStackTrace(`, `System.out.print`, `XLog.*` |
| nonnull | any Kotlin `!!`, unless the app's allowlist names that exact file and line |
| internet | the INTERNET permission on an app the allowlist marks as offline |
| trackers | Firebase, Crashlytics, Sentry, GlitchTip, AppsFlyer, Adjust, analytics and ad SDKs, `google-services.json`, Google API keys |
| links | any `http`/`https` URL in strings, layouts or code that is not on the app's allowlist |
| updates | self-update code, version checks, `market://` or Play Store links |
| secrets | keystore/`.jks`/`.p12`/`key.properties`/`google-services.json` files, signing passwords written as literals, private keys, tokens. A GitHub token must carry a digit, so a label that spells out the shape of one is not a finding |
| secrets_apk | key material inside the APK |
| sigcheck | signature verification code (PackageManager signature reads and hash comparisons) |
| permissions | a permission in the app manifest that is not on the app's allowlist |
| notification | `POST_NOTIFICATIONS` unless the app is one of the apps allowed to ask for it |
| lint | any lint error (needs `--lint-xml`); warnings are reported, never hidden |
| a11y | a clickable layout view with no label, or a Compose `Icon(` with no `contentDescription` |

## The allowlist

`rules-allowlist.json` holds one entry per app: repo, version, whether internet is allowed,
whether the notification permission is allowed, the permission list, and the reviewed
exceptions (missing Arabic strings, allowed links, reviewed `!!` sites, allowed log files,
allowed secret files, allowed accessibility sites).

A new app is a new entry. Nothing about any app is hard-coded in the script.

The permission lists were seeded from each app's manifest on 30 Dec 2026. That is the
baseline: the gate does not re-litigate what is already there, it fails the moment a
permission, a link, a log call or a key that was not there appears.

`make_allowlist.py` rebuilds the file from the catalog plus the current manifests. Run it
only when a new app is added, never to silence a failing build.

## In CI

Every build workflow in `public-build` should run the gate twice: once on the source tree
right after checkout, and once on the APK after the build, before anything is uploaded to
a release.

    - name: Rules gate (source)
      run: python3 rules_gate.py --app "$APP" --source build-src --lint-xml app/build/reports/lint-results.xml

    - name: Rules gate (APK)
      run: python3 rules_gate.py --app "$APP" --source build-src --apk "$APK" --aapt2 "$AAPT2"

A failing gate must stop the job, so nothing reaches Ahmed's release page. Keep the gate
and its allowlist in the same repository as the workflows so a change to a rule starts a
run and the history of every exception is visible in git.

## Reading the output

    == rules
      locales        PASS
      arabic         FAIL 12 violation(s)
                     51 translatable strings, 12 without Arabic
                     app/src/main/res/values/strings.xml  no Arabic value for "settings_title"

The last line names the file and the line. `RESULT: FAIL (...)` lists the failed rules.

## Line-level allows for a public key

`trackers_allow` and `secrets_allow` accept a line entry as well as a path fragment:

```json
"trackers_allow": [
  "app/src/main/java/org/schabi/newpipe/util/PoTokenWebView.kt:358",
  {"path": "app/src/main/java/org/schabi/newpipe/util/PoTokenWebView.kt",
   "line": 412, "reason": "BotGuard public key, not a credential"}
]
```

Rules for these entries:

- **Exact line only.** The entry matches one file and one line number. A path-only entry
  never matches a line-level check, so an allow can never silence a whole file.
- **One entry, both checks.** A `trackers_allow` line entry clears that exact line in the
  tracker check (the `AIza…` API-key scan) and in the secrets check. `secrets_allow` line
  entries clear the secrets check only.
- **Say why.** Use the dict form with a `reason`, or record it in the app's `notes`. A line
  allow without a written reason is indistinguishable from a mistake six months later.
- **A key file is still a key file.** `.jks`, `.keystore`, `.b12`, `.p12`, `.pfx` and a
  `.pem` holding a private key cannot be allowed at all; removing them is the only fix.

## The two locale rules, and why both exist

`locale_filter` is the early warning: it runs on the source tree and fails when there is no
`androidResources { localeFilters += listOf("ar", "en") }` (or the older `resConfigs "ar", "en"`)
in the app module, or when the filter does not list exactly Arabic and English. A tree with no
filter builds an APK that carries every locale its libraries ship, which is how an "Arabic" build
once shipped 100 languages.

`locales_apk` is the ground truth: it reads the built APK's resource table and fails on the exact
packaged set. Pass `--apk` on every build. A tree that has the filter still gets checked in the
APK, because the filter only governs what the app asks for, and the APK is what ships.

## Library strings in the Arabic rule

String names that start with a known library prefix - `exo_` (ExoPlayer), `mtrl_` (Material),
`nnf_` (NoNonsense-FilePicker) - are skipped by the **Arabic rule only**, and only when they sit
in a library module's res root (a module whose gradle declares `com.android.library`, or a path
under `libs/`, `third_party/`, `vendor/`). A dependency's strings are not our translation gap.

Nothing else skips them. A prefixed layout still gets checked for hardcoded English, missing
labels and links, because a dependency's layout can still put English on the screen.

A prefixed string in the **app module's** res root is ours: the repair agent copies a library
layout in and translates it, and that copy must pass like any other string. When a module cannot
be identified as app or library, its strings are checked - the safe direction.

## Trees with vendored sub-projects

Some trees carry a sub-project with its own `applicationId` and manifest - aShell You ships an
embedded scrcpy server and a helper module. Anything that reads "the first" gradle file or
manifest while walking the tree gets those wrong, so the gate resolves them the same way every
time:

- **applicationId**: the app module's own build file (`<root>/app/build.gradle[.kts]`) wins,
  then the shallowest module that declares one.
- **manifest**: `<root>/app/src/main/AndroidManifest.xml` first, then the manifest with the
  launcher activity, then the shallowest.
- **locale filter**: gradle files under `third_party/`, `libs/`, `vendor/`, `libraries/` are
  ignored, so a vendored sub-project's filter cannot stand in for the app module's.
- **res roots, manifests, source files**: all of them are checked, never just the first. A
  vendored module's manifest merges into the APK, so its permissions and trackers count.

## The two locale filter spellings, and the AGP conflict

`localeFilters` (current) and `resourceConfigurations` / `resConfigs` (older, still valid on its own)
both filter the packaged locales. `locale_filter` accepts either, and its note says which one it found.

It fails a tree that carries **both**, when `resourceConfigurations` lists a locale qualifier. AGP
9.5.3 refuses to build that combination: "When localeFilters are specified, resourceConfigurations
cannot include locale qualifiers." The fix line is in the violation: drop the locale qualifiers from
`resourceConfigurations` and keep `localeFilters` as the one place the locale list lives.

A tree with only `resourceConfigurations` passes. That spelling still filters the APK correctly, and
`locales_apk` is what proves the packaged result either way.

## generateLocaleConfig and the third pairing

`locale_config` fails two ways, both of which stop the build before a test runs:

- `androidResources { generateLocaleConfig = true }` with no `res/resources.properties` in the tree:
  the build dies at `:app:extractDebugSupportedLocales` with "No resources.properties file found".
  Fix: drop `generateLocaleConfig` (localeFilters alone is what the locale filter needs), or add
  `app/src/main/res/resources.properties` containing `unqualifiedResLocale=en`.
- `generateLocaleConfig` together with a hand-written LocaleConfig (`res/xml/locales_config.xml` or an
  `android:localeConfig` manifest attribute): AGP fails the build when automatic per-app language
  support is on and a LocaleConfig file exists. Fix: delete the hand-written file, or turn the flag off.

Only the flag inside AGP's own `androidResources { }` block counts. Some trees define a plugin
property of the same name - Shizuku's build has `generateRes` and `generateLocaleConfig` in its own
extension - and that is a different switch, so it is ignored.

## Comments never count

Both locale rules strip `//` and `/* */` comments before they look for anything. A comment that
mentions `localeFilters` is not a filter, and a commented-out one is not a filter either - in either
direction. Offsets are preserved when comments are blanked, so a reported line number still points at
real code.

## launcher_exception, reviewed

The rule exists for lint's `MissingLeanbackLauncher`: a module that switches that check off is a
library module saying "the TV-launcher question is not mine". It fails two things, both decidable
from the tree:

- A manifest that claims TV support (`android.software.leanback` with `android:required="true"`, or a
  leanback intent filter) and declares no `LEANBACK_LAUNCHER`. That is the defect lint reports,
  whether or not anyone switched the check off.
- A dishonest exception: the check is off in a module that then declares a launcher of its own, or
  off in a tree where no manifest declares `LEANBACK_LAUNCHER` at all, so the stated reason no longer
  holds.

A phone-only app with no TV launcher and no exception passes. That is a phone app, not a defect - the
older version of this rule failed every tree without a TV launcher, which is why Morphe manager (a
phone launcher, generated as activity-aliases by its build, no TV launcher anywhere) had to have it
loosened to build.

Whether an app has a launcher at all is a note, not a failure: Morphe injects its launcher from the
build, and a flavor manifest can carry one, so a missing launcher in the tree is not proof of a defect.

## xml_wellformed

Every XML in the tree must parse. An unclosed tag fails the resource step and nothing compiles, and a
text-level rule cannot see it.

## locale_reachability, and the Arabic rule's folder

A string that exists in a folder the device never resolves is a string that is not there. Morphe
manager shipped its Arabic in `values-ar-rSA` while its picker offered and stored plain `ar`; every
English string had an Arabic value, the Arabic rule passed, and the app fell back to English on an
ar-EG phone.

The line this rule draws is about claims, not about languages.

- **Arabic shipped only in region folders always fails.** `values-ar-rSA` answers Saudi Arabia, and a
  device set to plain `ar` or to `ar-EG` falls through to the default strings. No claim is needed:
  every app of Ahmed's is an Arabic app and plain `ar` is the setting the device actually holds.
  Fix: add `values-ar`.
- **Any other language shipped only in region folders fails only when the app claims that language.**
  Code on the Go carries AOSP's `bn-IN`, `uk-UA`, `zh-CN` and `zh-TW` because that is how upstream
  ships them; it has promised nobody plain Bengali, so the fallback is ordinary Android behaviour.
  That case is printed as a note with its reason, never as a failure, and it stays on the record.
- **A locale the app claims that nothing answers fails.** The claim is `res/xml/locales_config.xml`
  when the tree has one, otherwise `offered_locales` in the allowlist. CarrierIMS listing German and
  MP Manager listing German, Spanish and Persian with no folders behind them both fail here: the
  system picker offers a language and then shows English. The allowlist's `["ar", "en"]` default is
  not a claim by the app - an app with neither a config nor `offered_locales` has promised nobody a
  picker, and a missing Arabic folder is the Arabic rule's finding, not this one's.

A plain language folder answers every region of that language, so `values-ar` serves an `ar-EG`
device and also an `ar-SA` one. A default `values/` written in Arabic counts as plain Arabic - Ahmed's
own shape - so it is not a failure.

The Arabic rule now counts a translation only from folders the app can resolve: `values-ar` and
`values-b+ar`, plus a region folder when the app actually claims that region. Tonight's tree goes from
PASS to 531-style missing instead of quietly passing.

## locale_config_apk

The built APK's resource table is read with regions (`ar`, `ar-SA`, `en-US`) and every claimed locale
must be answerable by it. This is the check that would have caught tonight on the artifact itself:
the APK carried `en-US` only while the app offered `ar`. The resource table is a proxy for the
generated locale config - they come from the same folders - and it is proven against Morphe's next
APK before anyone relies on it.

## Which manifest the gate reads

`app/src/main/AndroidManifest.xml` first, then any other manifest under `app/`, then a manifest that
declares a LAUNCHER activity, then the shortest path. A flavour's manifest is not the app: Aurora
Store carries `app/src/huawei` and `app/src/preload` beside `app/src/main`, and the alphabetical
tie-break read the Huawei variant - two permissions, neither of them the ones the app asks for. The
permissions rule and the notification rule both read this manifest.

## Change-list claims

A release note may only claim a removal that has been checked on the artifact. On 2027-01-02 two
releases were published whose notes said a screen and its logging were gone: the APKs were clean, but
the repositories at those tags still carried the code, so the source beside the build was not the
source of the build. Nobody had asked the artifact the question the note answered.

`ci/CLAIMS.json` in the app's source tree makes the note machine-readable, and `rules_gate.py
--claims` checks it against the APK and the source zip that are about to be published:

    python3 rules_gate.py --app carrierims --source src --apk app.apk --aapt2 /path/aapt2 \
        --archive source.zip --claims src/ci/CLAIMS.json --tag-commit <sha the tag names>

Every claim gets a verdict: pass, fail, or unverifiable. Any fail or unverifiable stops the release;
there is no flag that turns an unverifiable claim into a pass. `publish_release.py` runs the check
itself before it uploads anything, prints the verdicts into GATES.txt, and refuses the release when
the notes carry a removal phrase (اتشال, removed, deleted, no longer) without a claims file, or when
a claim id is missing from the notes as `[claim:<id>]`.

Two kinds are implemented, the two that would have caught that night:

- `source_commit` - the source zip's git-archive comment must equal the commit the tag names. A zip
  with no comment (built by hand, repacked) fails. This is why `publish_release.py` now creates the
  tag at the built commit, or refuses when the tag already points elsewhere: the workflow used to
  build from a branch and publish under a tag, and GitHub created that tag at the default branch
  head.
- `manifest_exported` - no activity, service or receiver may be exported with no `android:permission`
  unless it is a launcher or a system tile. An exported component needs no user action to be opened
  by any app on the phone; NetForce 1.0.5-ar1 shipped exactly that.

The rest of the kinds (`component_absent`, `strings_absent`, `dex_no_refs`, `class_absent`,
`url_absent`, and their converses) are described in `claims/schema.json` and are refused as
unverifiable until they are implemented, so a claim can never pass on a promise.

## Patch-only trees are refused

A repository can publish the mod set and not the app: privacy-browser-arabic at `v3.20.1-ar5` is ten
`.patch` files and a README, newpipe-arabic at `v0.29.4-ar6` is `mods/`, shizukuplus-arabic is twelve
patches and two `_mod.apk`. Every rule would pass such a tree by finding nothing in it. The gate now
refuses it by name - patches present, no `AndroidManifest.xml` - and exits 2 without reporting a
result. Their release source zips are full applied trees, so a sweep of the release is not affected;
the refusal is for the day a release ships the patches themselves.

## The GitHub token pattern

`ghp_` and `github_pat_` matches must contain a digit. A real token is machine-generated and does;
Morphe's `settings_advanced_github_pat_export_include_label` writes out the shape of a token in a
label and has none, so the rule stopped failing an app for its own help text.
