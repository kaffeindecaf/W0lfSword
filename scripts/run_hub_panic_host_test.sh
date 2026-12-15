#!/usr/bin/env bash
# Host test for L6.4 (hub_panic .ips parser/classifier + JSON bundle export) and
# the L6.3 verbose log viewer ring in hub_log.c. Compiles the real app sources
# (no stub copies) on the host.
#
#   bash scripts/run_hub_panic_host_test.sh
set -euo pipefail

cd "$(dirname "$0")/.."

CC="${CC:-cc}"
OUT="${TMPDIR:-/tmp}/hub_panic_host_test"

# shellcheck disable=SC2086
"$CC" -std=gnu99 -Wall -Wextra -Werror -pthread \
    -Ipocs/hub_shell \
    -o "$OUT" \
    tests/hub_panic_host_test.c pocs/hub_shell/hub_panic.c pocs/hub_shell/hub_log.c

exec "$OUT"
