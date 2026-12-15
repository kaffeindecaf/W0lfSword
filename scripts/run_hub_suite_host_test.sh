#!/usr/bin/env bash
# Host test for L4.1-L4.4 (ROADMAP section L): the Hub app's sandbox-escape
# boundary suite, per-probe worker runner with timeout, safe-mode flag gating,
# and JSON + text report export.
#
# Compiles the exact hub_suite.c and hub_guard.c files that the iOS Hub app
# compiles (no stub copy), then runs the C test suite and validates JSON output.
#
#   bash scripts/run_hub_suite_host_test.sh
set -euo pipefail

cd "$(dirname "$0")/.."

CC="${CC:-cc}"
OUT="${TMPDIR:-/tmp}/hub_suite_host_test"

# shellcheck disable=SC2086
"$CC" -std=gnu99 -Wall -Wextra -Werror -pthread \
    -Ipocs/hub_shell \
    -o "$OUT" \
    tests/hub_suite_host_test.c pocs/hub_shell/hub_suite.c pocs/hub_shell/hub_guard.c

exec "$OUT"
