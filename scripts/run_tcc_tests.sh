#!/usr/bin/env bash
# Host tests for the TCC.db module (Chain B / C2.1 / BB-007):
#   - tests/test_tcc_sql.py (fixture schema, grant/revoke/list/inspect,
#     SQL-injection rejection, missing DB/table errors, schema variants,
#     idempotency, CLI end-to-end)
#   - host syntax/compile check of kexploit/tcc_escape.m against the system
#     SQLite headers (no Theos build, no device)
#
# No device, no network, no Theos.
set -euo pipefail

cd "$(dirname "$0")/.."

pytest_out=$(python3 -m pytest -q tests/test_tcc_sql.py)
printf '%s\n' "$pytest_out" | sed -E 's/ in [0-9.]+s$//'

python3 -m py_compile scripts/tcc_sql.py

CC="${CC:-cc}"
TMP="${TMPDIR:-/tmp}/tcc_escape_hostcheck"
rm -rf "$TMP"
mkdir -p "$TMP"

if ! "$CC" -std=gnu99 -E -x c - >/dev/null 2>&1 <<<'#include <sqlite3.h>'; then
    echo "SKIP host compile check: sqlite3.h not available to $CC"
    exit 0
fi

# kutils.h includes <mach/mach.h>, which only exists on Darwin hosts.  Provide
# the single typedef the prototype needs so the real module can be parsed on
# Linux too.
if ! "$CC" -std=gnu99 -E -x c - >/dev/null 2>&1 <<<'#include <mach/mach.h>'; then
    mkdir -p "$TMP/include/mach"
    cat > "$TMP/include/mach/mach.h" <<'EOF'
#ifndef _HOST_STUB_MACH_MACH_H
#define _HOST_STUB_MACH_MACH_H
typedef unsigned int mach_port_t;
#endif
EOF
    INCLUDE_MACH="-I$TMP/include"
else
    INCLUDE_MACH=""
fi

# Compile as C (the file is plain C / valid ObjC) so no Foundation/os_log is
# required on the host.  -fsyntax-only catches type/API mistakes without
# linking against libsqlite3 or W0lfSword's kernel helpers.
# shellcheck disable=SC2086
"$CC" -std=gnu99 -Wall -Wextra -Werror -Wno-unused-function -Wno-deprecated \
    -fsyntax-only -x c -I. $INCLUDE_MACH kexploit/tcc_escape.m

echo "OK: tests/test_tcc_sql.py + host syntax check kexploit/tcc_escape.m"
