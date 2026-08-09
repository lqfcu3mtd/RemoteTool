#!/usr/bin/env python3
"""Fail-closed formal release entry for RemoteTool.

Stage B deliberately has no secure product packager.  This entry validates the
versioned readiness document before performing any filesystem mutation.  Even
an accidentally all-green document remains blocked until the Stage H packager
is implemented and reviewed.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any


EXIT_GATE_NOT_READY = 78
EXIT_PACKAGER_UNAVAILABLE = 79
MAX_MANIFEST_BYTES = 64 * 1024
EXPECTED_TOP_LEVEL = {
    "schema_version",
    "product",
    "formal_release_enabled",
    "gates",
}
EXPECTED_GATES = {
    "secure_channel",
    "relay_gateway",
    "identity_and_authorization",
    "windows_service_boundary",
    "three_role_single_exe",
    "windows_compatibility_matrix",
    "stability_30_minutes",
    "authenticode",
}


class ManifestError(ValueError):
    """The release readiness document is malformed or ambiguous."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"duplicate field: {key}")
        result[key] = value
    return result


def load_manifest(path: pathlib.Path) -> dict[str, Any]:
    raw = path.read_bytes()
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest exceeds 64 KiB")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ManifestError("UTF-8 BOM is not permitted")
    try:
        text = raw.decode("utf-8", errors="strict")
        document = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"invalid strict JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ManifestError("top-level value must be an object")
    if set(document) != EXPECTED_TOP_LEVEL:
        raise ManifestError("top-level fields do not match the release schema")
    if document["schema_version"] != 1:
        raise ManifestError("unsupported schema_version")
    if document["product"] != "RemoteTool":
        raise ManifestError("manifest product mismatch")
    if type(document["formal_release_enabled"]) is not bool:
        raise ManifestError("formal_release_enabled must be boolean")
    gates = document["gates"]
    if not isinstance(gates, dict) or set(gates) != EXPECTED_GATES:
        raise ManifestError("gate fields do not match the release schema")
    if any(type(value) is not bool for value in gates.values()):
        raise ManifestError("all release gates must be boolean")
    return document


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--manifest",
        type=pathlib.Path,
        default=root / "packaging" / "release-gates.json",
    )
    parser.add_argument(
        "--dist-dir",
        type=pathlib.Path,
        default=root / "dist",
        help="reserved formal output path; never touched unless every gate passes",
    )
    args = parser.parse_args()

    try:
        document = load_manifest(args.manifest.resolve())
    except (OSError, ManifestError) as exc:
        print(f"RMT_RELEASE_GATE_INVALID: {exc}", file=sys.stderr)
        return EXIT_GATE_NOT_READY

    failed = sorted(name for name, passed in document["gates"].items() if not passed)
    if not document["formal_release_enabled"] or failed:
        details = ",".join(failed) if failed else "formal_release_enabled"
        print(
            "RMT_RELEASE_GATE_NOT_READY: formal release refused before output "
            f"mutation; incomplete={details}",
            file=sys.stderr,
        )
        return EXIT_GATE_NOT_READY

    print(
        "RMT_RELEASE_PACKAGER_UNAVAILABLE: Stage H secure three-role packager "
        "has not been implemented; formal release remains refused before "
        "output mutation",
        file=sys.stderr,
    )
    return EXIT_PACKAGER_UNAVAILABLE


if __name__ == "__main__":
    sys.exit(main())
