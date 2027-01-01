# public-build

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

## How a build runs

`build.yml` is started by hand with three inputs: the app key, the ref to build
and an optional release tag. It resolves the app key to a private repository
through the map kept in the private `app-catalog` repository, checks that
repository out at the ref with a token held as a secret, runs the gates, builds,
and publishes to that repository's release. Nothing is written back to this
repository at any point.

## Telling the owner what changes on his phone

An app whose build changes something he will notice keeps a short file in its own
source tree at `ci/RELEASE-NOTES.txt`, one line per change, in his words. The build
copies it into GATES.txt under "What changes on the phone", so the record of the
build says it and not only the message that came with it. No file, no section.
