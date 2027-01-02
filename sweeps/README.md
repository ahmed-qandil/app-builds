# Sweeps

One file per sweep of the published apps: `YYYY-MM-DD.tsv`, one row per app with
the published tag, PASS or FAIL from the shared gate, the failing rules with their
counts, and the allowlist version at the time.

How a sweep is taken, so the next one is comparable: run `sweeps/sweep.py`.

    python3 sweeps/sweep.py --token /path/to/token --table sweeps/YYYY-MM-DD.tsv

For each app in `rules-allowlist.json` it takes the **latest published release** (by
`published_at`, never a draft), downloads the source zip attached to it, extracts it,
and runs `rules_gate.py --app <key> --source <tree> --archive <zip>`. `--archive` makes
the gate's completeness guard run, so a short extraction is refused instead of
under-reported. An app whose release carries no source zip is recorded as such rather
than guessed.

Three things the script does on purpose. It rebuilds the tag list from the API at the
start of every run and never reads a cached one: on 2027-01-02 a cached list said "no
release" for Morphe, which had published that morning, and the sweep reported a clean
number for a tree it had never opened. If the refresh fails for any repository the run
stops and exits 1, because a sweep on stale data looks like evidence and is not. And for
a repository that holds two apps (`amaradio-arabic`, `pyrunner`), where one release
carries one app's tree, it walks that repository's published releases newest first and
takes the first whose tree carries the app's `applicationId`; the table records the tag
that was actually read.

`2027-01-02.tsv` is the first one, re-recorded at the end of the same day with the
locale rule set that replaced the region-split rule, the GitHub-token digit rule and
the patch-only refusal: 37 apps, 37 swept, 15 passed, 22 failed. Three fail
`locale_reachability` - CarrierIMS, MP Manager, and Morphe, whose Arabic lives only in
`values-ar-rSA`; Morphe published v2.13.0-ar1 at 09:42 that morning and the earlier
pass, working from a stale tag list, had no release to read for it. The whole gate stack
landed in this repository on 2027-01-01, so the December builds were measured against
rules that mostly did not exist when they were made. Treat it as a baseline, not a
regression list.
