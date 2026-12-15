#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
out=$(python3 -m pytest -q tests/test_bl_sbx_chain.py)
printf '%s\n' "$out" | sed -E 's/ in [0-9.]+s$//'
