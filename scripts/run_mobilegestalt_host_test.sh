#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

CC="${CC:-cc}"
OUT="${TMPDIR:-/tmp}/mobilegestalt_host_test"

# shellcheck disable=SC2086
"$CC" -std=gnu99 -Wall -Wextra -Werror \
    -I. \
    -o "$OUT" \
    tests/mobilegestalt_host_test.c mobilegestalt/mg_catalog.c

exec "$OUT"
