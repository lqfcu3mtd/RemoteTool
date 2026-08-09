#!/usr/bin/env bash
# Formal release entry.  Stage B intentionally refuses before touching dist/.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python}"

exec "$PYTHON_BIN" "$REPO_ROOT/tools/build_release.py" "$@"
