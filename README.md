# app-builds

Tooling only. This repository holds the gate stack and the build workflows; it
never holds a build input or a build output.

**The rule, in one paragraph.** No source tree, APK, archive, checksum file,
lint report, log or extracted directory is ever committed here, in any branch
and as any release asset. A build gets its source by checking out the private
app repository at a named ref, builds it in the runner, and uploads the APK,
the source archive, GATES.txt, SHA256SUMS.txt and SUPPRESSIONS.txt straight to
that private repository's release. `guard.py` runs as the first step of every
workflow and fails the run if the checkout contains a build input, if a file is
larger than 2 MB, or if any workflow commits, pushes or names a private
repository. Read this before adding anything here.

## What is in it

- `rules_gate.py`, `rules-allowlist.json` — Ahmed's rules, checked on the tree and on the APK.
- `gate2.py` — the Arabic/accessibility gate that reads the built APK.
- `suppressions.py` — the inventory of every lint suppression, with its reason.
- `secret-scan.py` and the `ar-gate-*.txt` allow lists.
- the per-app check scripts used by individual apps.
- `guard.py` — the guard described above.
- one generic workflow, `.github/workflows/build.yml`, that takes the app as an input.
- `recipe.py` and `recipes/<app>.json` — what a tree does differently from the default (module, Gradle and JDK, SDK packages, which APK ships, a `local.properties` its build reads).
- `RULES.md` — the rules gate's own documentation.

## How a build runs

A build starts from a trigger file, one per app: `triggers/<app>.json`, holding
`{"app", "ref", "publish", "release_tag", "attempt"}`. Committing that file is the
request; a push must change exactly one trigger file or the run fails rather than
guess which app was meant. `build.yml` can also be started by hand with the same
values as inputs. It resolves the app key to a private repository through the map
kept in the private `app-catalog` repository, checks that repository out at the
ref with a token held as a secret, runs the gates, builds, and publishes to that
repository's release. Nothing is written back to this repository at any point.

## Reading a failed build

The lint step runs with `--continue`, so it produces the complete report even when
it fails, and before it exits it prints every finding in that report under one
group: one line per finding as `file:line [id/severity] message`. That includes the
`NewApi`, `InlinedApi` and `UnusedAttribute` findings that were only warnings,
because those are the next round waiting to happen. Read the list before touching
the tree. Until it printed the whole report, each run named one file and the next
run named the next one; the first run that carried this change listed the
notification-permission finding and both leanback findings together, and they were
fixed in one commit instead of three rounds.

## The version field in the allowlist

`rules-allowlist.json` carries a `version` per app, and it means the tag that is
actually published, not the tag someone meant to publish. No rule reads it; it is
the record of which build was reviewed, so a stale value makes the record lie about
the app rather than changing any result. It is hand-maintained because nothing in
this repository may write back to it - the guard refuses a workflow that commits or
pushes - and the release it describes lives in another repository, which the gate
never sees. So it is corrected at publish time, and `allowlist-versions.py` reports
any app where it has drifted from the newest published release. Two repositories
hold two apps each and a release carries no applicationId, so those are listed and
skipped rather than guessed.

## Tokens

Two tokens exist and they are not interchangeable. Pushing to this repository
needs the `instinct-apps-builder` token; the older repo-push token is refused with
403 and should not be tried. The runner reads the private app repositories and
publishes their releases with `PRIVATE_REPO_TOKEN`, a repository secret; no agent
holds it. Every build agent pushes here with `instinct-apps-builder` only.

## Telling the owner what changes on his phone

An app whose build changes something he will notice keeps a short file in its own
source tree at `ci/RELEASE-NOTES.txt`, one line per change, in his words. The build
copies it into GATES.txt under "What changes on the phone", so the record of the
build says it and not only the message that came with it. No file, no section.
