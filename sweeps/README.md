# Sweeps

One file per sweep of the published apps: `YYYY-MM-DD.tsv`, one row per app with
the published tag, PASS or FAIL from the shared gate, the failing rules with their
counts, and the allowlist version at the time.

How a sweep is taken, so the next one is comparable: for each app in
`rules-allowlist.json`, take the **latest published release** (by `published_at`,
never a draft), download the source zip attached to it, extract it, and run
`rules_gate.py --app <key> --source <tree>`. An app whose release carries no source
zip, or whose repository holds two apps, is recorded as such rather than guessed.

`2027-01-02.tsv` is the first one, re-recorded at the end of the same day with the
locale rule set that replaced the region-split rule: 37 apps, 36 swept, 14 passed.
Morphe published v2.13.0-ar1 at 09:42 that morning, after the first pass, and is in
this record; the earlier pass had no release to read for it. The whole gate stack
landed in this repository on 2027-01-01, so the December builds were measured
against rules that mostly did not exist when they were made. Treat it as a
baseline, not a regression list.
