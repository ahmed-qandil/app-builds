#!/usr/bin/env python3
"""Per-app build recipe.

The workflow is one file for every app, so whatever a tree does differently from
the default belongs here rather than in a branch of the workflow: the Gradle
module that holds the app, the directory it builds into, the Gradle and JDK
versions it needs, extra SDK packages, which APK to ship when the tree splits
them, and a local.properties for a root build script that reads one.

    python3 recipe.py env <app>                      KEY=VALUE lines for $GITHUB_ENV
    python3 recipe.py local-properties <app> <path>  write that file when the recipe lists entries

An app with no recipe file gets the defaults every other app has always had.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

DEFAULTS = {
    "gradle_version": "",
    "java": "",
    "module": ":app",
    "module_dir": "app",
    "apk_pick": "",
    "sdk_packages": [],
    "test_tasks": "",
    "local_properties": None,
}


def load(app):
    data = dict(DEFAULTS)
    path = os.path.join(HERE, "recipes", app + ".json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data.update(json.load(f))
    return data


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    mode, app = argv[1], argv[2]
    d = load(app)
    if mode == "env":
        print("APP_MODULE=" + d["module"])
        print("APP_MODULE_DIR=" + d["module_dir"])
        print("APP_GRADLE_VERSION=" + str(d["gradle_version"] or ""))
        print("APP_JAVA_RECIPE=" + str(d["java"] or ""))
        print("APP_APK_PICK=" + str(d["apk_pick"] or ""))
        print("APP_SDK_PACKAGES=" + " ".join(d["sdk_packages"] or []))
        print("APP_TEST_TASKS=" + str(d["test_tasks"] or ""))
        return 0
    if mode == "local-properties":
        if len(argv) < 4:
            print("local-properties needs a path", file=sys.stderr)
            return 2
        props = d.get("local_properties")
        if props is None:
            print(f"{app} needs no local.properties")
            return 0
        with open(argv[3], "w", encoding="utf-8") as f:
            for k, v in props.items():
                f.write(f"{k}={v}\n")
        print(f"wrote {argv[3]} for {app}: {len(props)} entr(y/ies)")
        return 0
    print(f"unknown mode {mode}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
