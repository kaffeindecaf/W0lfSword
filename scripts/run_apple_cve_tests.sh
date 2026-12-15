#!/usr/bin/env bash
# Run the offline Apple CVE database tests with normalized timing output.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1

python3 -m pytest -q tests/test_apple_cve_db.py "$@" \
    | sed -E 's/ in [0-9]+\.[0-9]+s$/ in <time>/'
