Trigger files live here, one per app: triggers/<app>.json, where <app> is the key
from the private map. A file is committed, the workflow reads the app's own file,
and the run is that push. It carries an app key, a ref and the publish switch,
never a source tree.

One file per app means two agents building two apps never overwrite each other's
request. A push must change exactly one trigger file; the workflow refuses a push
that changes none or several.

triggers/next.json is retired: it was one shared file for every app, and the
workflow now rejects a push that touches it. Leave it alone; do not write to it.
