#!/usr/bin/env python3
"""Negative release test: every refusal must preserve existing dist bytes."""

from __future__ import annotations

import argparse
import json
import pathlib
import subprocess
import sys
import tempfile


def snapshot(root: pathlib.Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def invoke(entry: pathlib.Path, manifest: pathlib.Path, dist: pathlib.Path) -> int:
    completed = subprocess.run(
        [
            sys.executable,
            str(entry),
            "--manifest",
            str(manifest),
            "--dist-dir",
            str(dist),
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if completed.returncode == 0:
        raise AssertionError("formal release unexpectedly succeeded")
    if "formal release" not in (completed.stdout + completed.stderr).lower():
        raise AssertionError("release refusal did not provide stable context")
    return completed.returncode


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=pathlib.Path, required=True)
    args = parser.parse_args()
    source_root = args.source_root.resolve()
    entry = source_root / "tools" / "build_release.py"
    repository_manifest = source_root / "packaging" / "release-gates.json"

    with tempfile.TemporaryDirectory(prefix="rmt-release-negative-") as temp_text:
        temp = pathlib.Path(temp_text)
        dist = temp / "dist"
        nested = dist / "verified-previous"
        nested.mkdir(parents=True)
        (dist / "sentinel.bin").write_bytes(b"previous-release\x00\xff")
        (nested / "manifest.txt").write_text("keep me\n", encoding="utf-8")
        before = snapshot(dist)

        first_rc = invoke(entry, repository_manifest, dist)
        if first_rc != 78:
            raise AssertionError(f"incomplete gate returned {first_rc}, expected 78")
        if snapshot(dist) != before:
            raise AssertionError("incomplete release gate changed existing dist")

        all_green = temp / "all-green.json"
        document = json.loads(repository_manifest.read_text(encoding="utf-8"))
        document["formal_release_enabled"] = True
        document["gates"] = {name: True for name in document["gates"]}
        all_green.write_text(json.dumps(document), encoding="utf-8")
        second_rc = invoke(entry, all_green, dist)
        if second_rc != 79:
            raise AssertionError(f"missing packager returned {second_rc}, expected 79")
        if snapshot(dist) != before:
            raise AssertionError("unavailable packager changed existing dist")

    print("release gate refusal preserved all pre-existing dist bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
