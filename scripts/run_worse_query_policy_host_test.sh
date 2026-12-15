#!/usr/bin/env bash
# Host test for the worse_query port's policy decisions
# (kexploit/worse_query_policy.c) — flag selection for the iOS 26/27 App Group
# route and the error vocabulary the probe and hub app log.
#
# The escape itself needs containermanagerd + an App Group entitlement on a live
# device; this compiles the same decision file the engine ships, no stubs.
#
#   bash scripts/run_worse_query_policy_host_test.sh
set -euo pipefail

cd "$(dirname "$0")/.."

CC="${CC:-cc}"
OUT="${TMPDIR:-/tmp}/worse_query_policy_host_test"

# shellcheck disable=SC2086
"$CC" -std=gnu99 -Wall -Wextra -Werror \
    -I. \
    -o "$OUT" \
    tests/worse_query_policy_host_test.c kexploit/worse_query_policy.c

exec "$OUT"
