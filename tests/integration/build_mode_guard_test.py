#!/usr/bin/env python3
"""Verify the configured build tree cannot mislabel Legacy executables."""

from __future__ import annotations

import argparse
import pathlib
import sys


def read_cache(path: pathlib.Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="strict").splitlines():
        if not line or line.startswith(("#", "//")) or "=" not in line:
            continue
        key_with_type, value = line.split("=", 1)
        key = key_with_type.split(":", 1)[0]
        values[key] = value
    return values


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary-dir", type=pathlib.Path, required=True)
    parser.add_argument("--expect-insecure-dev", choices=("yes", "no"), required=True)
    args = parser.parse_args()

    binary_dir = args.binary_dir.resolve()
    cache = read_cache(binary_dir / "CMakeCache.txt")
    insecure_enabled = cache.get("RMT_INSECURE_DEV") == "ON"
    expected = args.expect_insecure_dev == "yes"
    if insecure_enabled != expected:
        raise AssertionError(
            f"cache RMT_INSECURE_DEV={insecure_enabled}, expected {expected}")

    output_dir = binary_dir / "bin"
    old_names = [output_dir / "remote_tool.exe", output_dir / "agent_windows.exe"]
    marked_names = [
        output_dir / "remote_tool-insecure-dev.exe",
        output_dir / "agent_windows-insecure-dev.exe",
    ]
    if any(path.exists() for path in old_names):
        raise AssertionError("an unmarked Legacy executable exists in the build output")

    if expected:
        if cache.get("CMAKE_BUILD_TYPE") != "Debug":
            raise AssertionError("insecure-dev build is not Debug")
        missing = [path.name for path in marked_names if not path.is_file()]
        if missing:
            raise AssertionError(f"missing marked insecure-dev executables: {missing}")
    elif any(path.exists() for path in marked_names):
        raise AssertionError("default/Release build contains an insecure-dev executable")

    print(
        f"build mode guard verified: insecure_dev={expected} "
        f"build_type={cache.get('CMAKE_BUILD_TYPE', '')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
