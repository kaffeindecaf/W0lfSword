#!/usr/bin/env bash
# Re-run the host-side verification harnesses for the 2026-09-11 device-day bug
# list (ROADMAP section 0.12 here, section 0.6 in W0lfTerm) and compare each run
# with the exit status and output hash recorded in docs/WORKLOG.md.
#
# Why this exists: the worklog is the evidence that the BUG.1/BUG.3/BUG.4/BUG.5
# fixes hold on this host. A hash in a worklog is only worth something if the
# next person can reproduce it, so this script reruns every logged command and
# reports PASS (rc and hash both match) or DRIFT (paste the new hash into the
# worklog only after understanding WHY it moved - a changed check count is a
# code change, not a flake).
#
# Every command here is host-only: it compiles C with the host cc, runs a Python
# source lint, or runs the Theos cross-build. It touches no device and issues no
# device command (the "Live device smoke" section of scripts/regression.sh is
# deliberately NOT part of this file - it ssh's to .w0lfsword/active_device).
#
#   bash scripts/check_host_verification.sh
#   bash scripts/check_host_verification.sh --with-builds
#   W0LF_TERM=/path/to/W0lfTerm bash scripts/check_host_verification.sh --with-builds
#
# --with-builds adds the cross-builds (make libengine, the W0lfTerm ipa build and
# the static check on the linked binary); they are host-only too, just slower.
#
# Pins re-taken 2026-09-15 (six entries, all from one cause and one harness bug):
#
#   * the T18 yield edit in kexploit/kexploit_opa334.m (both free-thread waits
#     end in `pthread_yield_np();` instead of a bare `;`) landed AFTER the last
#     capture, so every derived artifact moved: the engine archive
#     (`engine_lib_archive`), the linked W0lfTerm binary (`app_binary`) and the
#     addresses in `app_static_symbols`; its `nm` symbol set and the string
#     counts are UNCHANGED - only the addresses shifted by the new code size.
#   * `bug2_release_paths` prints the src line number of each traced exit, and
#     the same edit moved them (1975 vs 1984); the check count is unchanged at
#     56, 0 failed.
#   * `bug2_release_paths_self` was FAILING (rc=1, "SOME MUTATIONS WERE
#     MISSED"): one mutation still targeted the pre-yield `while (...) ;` shape,
#     so it never applied and the rule it guards was untested. The mutation now
#     drops the stop-flag half of free_thread's first wait; the selftest is
#     "all mutations caught" again.
#   * `trm_shell_host_test` drifted for a reason that had nothing to do with the
#     tests: its own stdout was fully buffered when redirected, so a `df` child
#     spawned by the selftest path wrote into the middle of a parent line and
#     the interleave moved between runs. tests/trm_shell_host_test.c now line-
#     buffers stdout, and the canon hash is byte-stable over repeated runs.
#
# Pins re-taken 2026-09-27 (W0lfTerm 0.24, BUG.8; ten entries, all from one cause):
#
#   * the BUG.8 fix landed in the engine (probe_restore_policy.c gains
#     probe_pointer_write_for/probe_release_may_close, kexploit_opa334.m gates the
#     pointer retarget on the inert-field round trip and leaks the spray instead
#     of closing it when the put-back is unconfirmed), so every derived artifact
#     moved: `engine_lib_build`, `engine_lib_archive`, `app_ipa_build` (0.23 ->
#     0.24), `app_binary` and the addresses in `app_static_symbols`.
#   * `krw_zone_write` moved because the host test gained BUG.8's case (eight new
#     checks, 116 -> 124, 0 failed) - a check-count change is a code change, and
#     this one is the cause.
#   * `scan_budget_cancel` / `scan_budget_cancel_self` moved with the lint's two
#     new BUG.8 checks and six new mutations (42 -> 44 checks, 54 -> 60 mutations,
#     all caught).
#   * `bug2_release_paths` / `_self` print the src line number of each traced
#     exit, and the engine edits moved them; the check count is unchanged (56, 0
#     failed) and the two new lines are the gate and the release decision.
#
# Pins re-taken 2026-09-20 (W0lfTerm ANIM.1/ANIM.2/ANIM.3, six entries): the
# app-side launch work moved the app and everything derived from it, and one new
# entry joined the suite.
#
#   * `scan_budget_cancel` (25 -> 30 checks) and `scan_budget_cancel_self`
#     (21 -> 31 mutations): the lint gained the ANIM app checks (one caret gate,
#     the art-then-banner order, the line fade and its cadence bound, the build
#     wiring) and a mutation each for the ways those can rot - a text path that
#     forgets the caret gate, a launch path that boots the banner directly, a
#     boot paced by a literal instead of term_anim.c, an art line rule that
#     drifts from the host test, the art dropping out of the resource list, a
#     fade range left pointing into text a trim moved, a fade duration that is a
#     literal, the fade cap ignored, the art fading line by line again, and a
#     fade longer than the log hook's batch cadence.
#   * `term_anim_host_test` is new: the app's term_anim.c (caret blink rule, boot
#     budget arithmetic, the line-fade rule and its frame count) driven on the
#     host, 36 checks. It reads the art from THIS tree, which is the file the
#     W0lfTerm Makefile copies into the bundle, so the sequence it prices is the
#     sequence the device draws.
#   * `app_ipa_build` moved because the app rebuilt (new source file, new
#     resource, version label 0.20 -> 0.21), and `app_binary` with it
#     (396151837a0e... -> e06e5674... -> 214fd5c0... -> 725384bd..., the ANIM.5
#     build). The canon log hash has not moved since the first 0.21 build: the
#     file list and the version label are what it sees, and neither changed.
#   * the ANIM.5 pass (transitions: `clear` scrolls, a theme cross-fade, the
#     settings slide) moved the two lint hashes again - 30 -> 31 checks,
#     31 -> 36 mutations (a `clear` that ignores Reduce Motion, output wiped by
#     the scroll it landed during, a cross-fade per settings tick, the sheet
#     losing its slide, a dismissal that animates under Reduce Motion) - and the
#     harness to 36 checks. `app_static_symbols` grew the ANIM.5 symbols
#     (_term_should_animate, _term_settings_slide, _term_clear_scroll_ms,
#     _term_theme_crossfade_ms).
#   * `app_static_symbols` grew the term_anim symbols, the two new selector
#     strings and the bundled-art comparison (`cmp` against
#     scripts/wolf_art.txt) so a bundle that ships stale art fails the suite.
#   * the ANIM.4 pass (the live status pill) moved both lint hashes (31 -> 38
#     checks, 36 -> 43 mutations: a pill that takes touches, a telemetry timer
#     that runs when there is nothing to sample, a pulse that ignores Reduce
#     Motion, a detail line that stops coming from term_anim.c, a cancel that
#     stops marking the pill, a verdict badge that never leaves, and the view
#     reading the engine header for itself) and the anim harness to 66 checks.
#     `term_anim_host_test` moved with them. `app_ipa_build` moved because the
#     app was rebuilt (new view code, version label 0.21 -> 0.22), and
#     `app_binary` / `app_static_symbols` with it (725384bd... -> cc282d3d...).
#     The ANIM.4 symbols and the pill's own strings are in the nm/strings lists
#     below, so the shipped binary is proved to carry what the host test drives.
#
# Pins re-taken 2026-09-24 (one entry, and the mask it needed):
#
#   * `trm_shell_host_test` came up BAD with no harness change in between:
#     `git diff f999d55..HEAD -- terminal tests/trm_shell_host_test.c
#     scripts/run_trm_host_test.sh` is empty, yet the canon hash had moved. The
#     cause was the host: the Parrot kernel update of 2026-09-22 (7.0.13 ->
#     7.1.13) changed the one line the mask did not cover, `uname | [sh] Linux
#     7.0.13+parrot7-amd64 ... `. Proof, not assumption: feeding today's log
#     through the OLD mask with only that string put back to its pre-update value
#     reproduces the old pin exactly (89e5f65f...).
#   * so the mask now covers host identity (the kernel string, the caller's
#     uid/euid/gid/egid, SHELL, the machine type `cpu` prints) and `canon-trm`
#     also drops the compiler's own diagnostic preamble - run_trm_host_test.sh
#     compiles with $CC every run, and gcc's wording is the toolchain's, not this
#     tree's evidence (rc proves the compile). A new `canon_mask` check pins the
#     claim from both sides: two logs that differ only in host identity hash the
#     same, a changed verdict still moves the hash.
#   * `engine_lib_archive` printed a different expected hash than the one it
#     compares against (the pre-BUG.7 value), so a real drift would have reported
#     the wrong "want". Rebuilt to confirm which is live: `make libengine` ->
#     808K / 53 objects, 9acea996... - the value the check compares and now also
#     the value its failure path prints.
#
# Re-pin only with a reason like the above: a count that changes is a code
# change, not a flake.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"
TERM_SRC="${W0LF_TERM:-$HOME/Desktop/W0lfTerm}"
OUT="${TMPDIR:-/tmp}/w0lf_host_verification"
mkdir -p "$OUT"

WITH_BUILDS=0
[ "${1:-}" = "--with-builds" ] && WITH_BUILDS=1

PASS=0
FAIL=0

# Output lines that are inherently different on every run, masked before hashing
# in "canon" mode: the trm_shell harness runs real commands and prints the live
# system state (date, df, loadavg, its own pid and its random temp dir), and the
# Theos build prints its parallel compile order plus the zip's mtimes.
#
# The next four are host identity rather than run identity: `uname` prints THIS
# machine's kernel string, `id` the caller's uid/gid, `env` its SHELL and `cpu`
# its machine type. They move when the host moves - a kernel upgrade did exactly
# that on 2026-09-22 and looked like drift until the cause was proved - and BAD
# must mean "the tree moved", nothing else.
CANON_SED='
  s#/tmp/trm_shell_test_[A-Za-z0-9]+#/tmp/trm_shell_test_TMPDIR#g
  s/pid=[0-9]+ ppid=[0-9]+/pid=N ppid=N/
  s/uid=[0-9]+ euid=[0-9]+ gid=[0-9]+ egid=[0-9]+/uid=N euid=N gid=N egid=N/
  s#\| \[sh\] Linux [^|]*#| [sh] UNAME#
  s#\| \[sh\] SHELL=[^|]*#| [sh] SHELL=N#
  s#\| \[sh\] model +[A-Za-z0-9_-]+$#| [sh] model ARCH#
  s#\| \[sh\] [0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:]{8} [+-][0-9]{4}#| [sh] DATE#
  s#\| \[sh\] load +[0-9.]+ [0-9.]+ [0-9.]+#| [sh] loadavg N N N#
  s#total=[0-9]+MB free=[0-9]+MB avail=[0-9]+MB#total=NMB free=NMB avail=NMB#
  s/[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}/DATE TIME/g'

# canon-trm: CANON_SED plus a drop of the compiler's diagnostic preamble.
# run_trm_host_test.sh compiles with $CC on every run, so gcc's own wording and
# the line numbers it quotes sit in the log before the report starts; that text
# belongs to the toolchain, not this tree, and every line here carries a verdict
# prefix ("rc=", "ok", "BAD", "[") that the drop cannot touch.
CANON_SED_TRM="$CANON_SED
  /^In file included from /d
  /:[0-9]+:[0-9]+: warning: /d
  /:[0-9]+:[0-9]+: error: /d
  /^[[:space:]]*[0-9]+ \|/d
  /^[[:space:]]*\|/d"

# check <name> <cwd> <expected-rc> <expected-hash> <raw|canon> <command>
check() {
    local name="$1" dir="$2" erc="$3" ehash="$4" mode="$5" cmd="$6"
    local log="$OUT/$name.log"
    ( cd "$dir" && eval "$cmd" ) >"$log" 2>&1
    local rc=$?
    local got
    if [ "$mode" = raw ]; then
        got=$(sha256sum <"$log" | cut -d' ' -f1)
    elif [ "$mode" = canon-trm ]; then
        got=$(sed -E "$CANON_SED_TRM" "$log" | sort | sha256sum | cut -d' ' -f1)
    else
        got=$(sed -E "$CANON_SED" "$log" | sort | sha256sum | cut -d' ' -f1)
    fi
    if [ "$rc" = "$erc" ] && [ "$got" = "$ehash" ]; then
        printf 'ok   %-34s rc=%s %s (%s)\n' "$name" "$rc" "${got:0:16}..." "$(wc -c <"$log") bytes"
        PASS=$((PASS + 1))
    else
        printf 'BAD  %-34s rc=%s (want %s) sha256=%s\n' "$name" "$rc" "$erc" "$got"
        printf '     want %s\n     log %s\n' "$ehash" "$log"
        FAIL=$((FAIL + 1))
    fi
}

echo "host verification suite - cwd=$ROOT"
echo "raw logs: $OUT"
echo

# --- the three named harnesses (ROADMAP 0.12 BUG.1 / BUG.3 / BUG.5) ---
check krw_zone_write         "$ROOT" 0 49f3dc3aa16d9674f65628be2c4f5fb5d35f2de1005d9cffcbe0a863d2367f0d raw \
    'bash scripts/run_krw_zone_write_host_test.sh'
# BUG.7: the window the clamp is given is the kalloc bucket read out of the zone
# (pcb -> inpcbinfo.ipi_zone -> z_elem_size), including the refusal verdict for an
# object whose bucket contradicts the field table. Same decision file the engine
# archive compiles (kexploit/krw_zone_size.c).
# re-pinned 2026-09-27 (the 0x67 wrap): the canonical-pointer guard in
# kexploit/krw_zone_size.c now refuses the all-ones poison that passed the old
# test and then wrapped into a read at 0x67 (the device log's 'kaddr isn't
# valid' spam), so the harness prints one more check.
check krw_zone_size          "$ROOT" 0 0a5414e616200aafc94e0b4c7956bda8e5c264ad105bfc6ea2367635d62512e7 raw \
    'bash scripts/run_krw_zone_size_host_test.sh'
# BUG.1 end to end: the same two files, driven through the probe's
# save -> corrupt -> exit -> put-back sequence (the 32-byte overrun injected,
# then the -1 and -7 exits), plus its own selftest on temp copies.
check probe_restore_e2e      "$ROOT" 0 62f760e7402071fcb823a7ec5191904e098ac6b520907ef13135ba6fa729cf4b raw \
    'bash scripts/run_probe_restore_e2e_host_test.sh'
check probe_restore_e2e_self "$ROOT" 0 97e2173af1a31a7e57ebcfb20289a524b99f1b74723faee2507578c38840a935 raw \
    'python3 scripts/probe_restore_e2e_selftest.py --selftest'
check kwrite_counter         "$ROOT" 0 1dc9c1d4b0e35b86e23667ff627e4b57bb7f6ec8385e622fc78c585dd6424e63 raw \
    'bash scripts/run_kwrite_counter_host_test.sh'
# BUG.6: the disk-write throttle (the fsync rate gate), counted with a simulated
# clock. Its source (utils/tweak_log_policy.c) is the one the engine archive and
# the tweak build ship, so a drift between tested and shipped fails at entry 12f.
check tweak_log_throttle     "$ROOT" 0 d59cd9fd7d8be99c390a569e1c7430af0b37a8023433fc4beaf5806b530653ab raw \
    'bash scripts/run_tweak_log_throttle_host_test.sh'
# re-pinned 2026-09-27 (ICON.1 / KB.1): the lint gained the icon-set check and
# the three keyboard checks (38 -> 42 checks, 43 -> 54 mutations), so both
# hashes moved.
check scan_budget_cancel     "$ROOT" 0 5ae245c7786ed68314abe18700b7865602753d6dbbaf613467d9552cb58fa97d raw \
    'python3 scripts/check_scan_budget_cancel_writes.py'
check scan_budget_cancel_self "$ROOT" 0 6e41cc60b78b4d088751dc7965a97f00db3e8b0510bf50ef1a5ef3cc591eae40 raw \
    'python3 scripts/check_scan_budget_cancel_writes.py --selftest'
# ANIM.1 / ANIM.3: the launch animations' decisions (term_anim.c) - the caret
# blink rule and the boot sequence's budget arithmetic. The app compiles the same
# file (app entry term_anim.c in the W0lfTerm Makefile) and the harness reads the
# art from this tree, which is the art the Makefile copies into the bundle, so
# the sequence the test prices is the sequence the device draws.
# re-pinned 2026-09-27 (KB.1): the harness gained the keyboard's geometry - the
# three sizes, their row heights and per-row key widths, against the system
# keyboard's 216 pt (66 -> 87 checks).
check term_anim_host_test    "$ROOT" 0 89f328d5bbf57f8f83cfa16407bf636ad07c123f0287542a3234f654a127382d raw \
    'bash "$TERM_SRC/scripts/run_term_anim_host_test.sh"'

# --- the rest of regression.sh's host half (run directly, never the whole file) ---
# re-pinned 2026-09-18 (BUG.7): the lint gained six zone-window checks and four
# mutations for them (the bucket read delegated to the tested chain, the injected
# reader, the field-span floor, the refused-window branch), so both hashes moved:
# 55 checks / 19 mutations before, 61 / 23 after.
# re-pinned 2026-09-27: this lint PRINTS the engine source line numbers it
# traces, so the pointer guard's new lines in kexploit_opa334.m moved its
# output (61 checks / 23 mutations, unchanged).
# re-pinned 2026-09-28 (shell tail/wc + the -Wframe-address build fix): the
# trm_shell harness gained section [10] (108 -> 125 checks), and
# kexploit_opa334.m's early_kread dropped its __builtin_return_address(1) call,
# which moved every line this lint traces. Same counts either side (61 checks /
# 23 mutations, all mutations caught); only line numbers and the harness output
# moved.
check bug2_release_paths     "$ROOT" 0 7e56a52dcec408bb07a4feba7564204c3fc4024f0dec5dd74bfc6f0f8e2a2593 raw \
    'python3 scripts/check_bug2_release_paths.py'
check bug2_release_paths_self "$ROOT" 0 faba74ef11ee5609a030cbfe613c32700dd549b4de5d8268b1ff94e908630508 raw \
    'python3 scripts/check_bug2_release_paths.py --selftest'
check test_offsets           "$ROOT" 0 eead34fbfc466f966c32ceb1d2e43f1312400ccf97fa2894239a85550f47857d raw \
    'python3 scripts/test_offsets.py'
# re-pinned 2026-09-11 (T14): check_pressure_budget.py gained its 8th check (the
# disk-write accounting against the 1 GB/day limit) and two selftest mutations, so
# both hashes moved. 7 checks / 7 mutations before, 8 / 9 after.
check pressure_budget        "$ROOT" 0 91bd530e7bf386a527b9d56e01bae5812821c5a281315bd6ffd4c3ac3c29d549 raw \
    'python3 scripts/check_pressure_budget.py'
check pressure_budget_self   "$ROOT" 0 98be7a751526bbd282f158c2d0522a78acedb4f8f8797d2f7f78217b534fe9ad raw \
    'python3 scripts/check_pressure_budget.py --selftest'
# re-pinned 2026-12-14 (Revealer ports): the chain selector gained the
# worse_query row (26.7–27.2) and three golden cases (26.7/27.2 worse_query,
# 27.2 A12/A13 usbliter8 precedence, 27.3 no-chain), so the grid output moved.
check test_chain_select      "$ROOT" 0 edab5d850608f42c578c45a9f7f2865ac963c0bd3158f3f1cc7973b33749102a raw \
    'bash scripts/test_chain_select.sh'
# 2026-12-14 (Revealer ports): new host suite — AirLift ZIP/Books generator +
# run-loop tests, worse_query policy decisions, and static wiring checks for
# worse_query, Lightshield, authd_nday, Serotonin reference and the CLI matrix.
check revealer_tests         "$ROOT" 0 6748866618ef773d285b5622aecd477572acb637727a8624f3e5750502a0eb40 raw \
    'bash scripts/run_revealer_tests.sh'
# The trm_shell harness is the one host check whose raw output cannot be byte
# stable (it prints live df/date/loadavg/pid AND host identity): rc + the
# canonical hash instead, with the compiler preamble dropped (canon-trm).
check trm_shell_host_test    "$ROOT" 0 344fa87d4442038fb23af304741d57ff14e940e1d1af347944fd564458cdee91 canon-trm \
    'bash scripts/run_trm_host_test.sh'

# The mask is only worth what it proves, so pin it from both sides: two logs
# that differ ONLY in host identity (kernel string, caller creds, SHELL, machine
# type) must hash the same, and a changed verdict must still move the hash. Fails
# if a mask rule above is deleted, or if a new host line starts leaking into the
# trm pin (the way the kernel string did until 2026-09-24).
mask_probe=$(printf '%s\n' \
    '  rc=0  uname                                  | [sh] Linux 7.0.13+parrot7-amd64 #1 SMP (2026-07-12) x86_64' \
    '  rc=0  id                                     | [sh] uid=1000 euid=1000 gid=1002 egid=1002 pid=17 ppid=16' \
    '  rc=0  env                                    | [sh] SHELL=/bin/bash' \
    '  rc=0  cpu                                    | [sh] model      x86_64' \
    | sed -E "$CANON_SED" | sort | sha256sum | cut -d' ' -f1)
mask_probe_other=$(printf '%s\n' \
    '  rc=0  uname                                  | [sh] Linux 7.1.13+parrot7-amd64 #1 SMP (2026-09-12) aarch64' \
    '  rc=0  id                                     | [sh] uid=501 euid=501 gid=20 egid=20 pid=4821 ppid=4819' \
    '  rc=0  env                                    | [sh] SHELL=/bin/zsh' \
    '  rc=0  cpu                                    | [sh] model      arm64' \
    | sed -E "$CANON_SED" | sort | sha256sum | cut -d' ' -f1)
mask_probe_verdict=$(printf '%s\n' \
    '  rc=1  uname                                  | [sh] Linux 7.1.13+parrot7-amd64 #1 SMP (2026-09-12) x86_64' \
    '  rc=0  id                                     | [sh] uid=1000 euid=1000 gid=1002 egid=1002 pid=17 ppid=16' \
    '  rc=0  env                                    | [sh] SHELL=/bin/bash' \
    '  rc=0  cpu                                    | [sh] model      x86_64' \
    | sed -E "$CANON_SED" | sort | sha256sum | cut -d' ' -f1)
if [ "$mask_probe" = "$mask_probe_other" ] && [ "$mask_probe_verdict" != "$mask_probe" ]; then
    printf 'ok   %-34s host identity masked, a verdict change still moves the hash\n' "canon_mask"
    PASS=$((PASS + 1))
else
    printf 'BAD  %-34s host identity masked=%s, verdict still hashes the same=%s\n' \
        "canon_mask" "$([ "$mask_probe" = "$mask_probe_other" ] && echo yes || echo no)" \
        "$([ "$mask_probe_verdict" = "$mask_probe" ] && echo yes || echo no)"
    FAIL=$((FAIL + 1))
fi
check py_compile             "$ROOT" 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 raw \
    'python3 -m py_compile scripts/check_scan_budget_cancel_writes.py scripts/check_bug2_release_paths.py scripts/check_pressure_budget.py scripts/probe_restore_e2e_selftest.py'
check bash_syntax            "$ROOT" 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 raw \
    'bash -n scripts/run_krw_zone_write_host_test.sh scripts/run_probe_restore_e2e_host_test.sh scripts/run_kwrite_counter_host_test.sh scripts/run_tweak_log_throttle_host_test.sh scripts/build_libengine.sh scripts/regression.sh "$TERM_SRC/scripts/run_term_anim_host_test.sh" "$TERM_SRC/scripts/build_ipa.sh"'

if [ "$WITH_BUILDS" = 1 ]; then
    echo
    [ -d "$TERM_SRC" ] || { echo "BAD  W0lfTerm tree not found at $TERM_SRC (set W0LF_TERM)"; FAIL=$((FAIL + 1)); }
    if [ -d "$TERM_SRC" ]; then
        # 1) engine archive: the host-tested C files are in it, so a drift
        #    between the tested sources and the shipped ones fails here.
        #    Re-pinned 2026-09-18 (BUG.7): the engine gained the zone-bucket read
        #    (kexploit/krw_zone_size.c is a new archive member and
        #    kexploit_opa334.m now delegates its chain to it), so the build log
        #    (804K/52 objects -> 808K/53 objects), the archive and the linked app
        #    all moved. The archive was rebuilt with a 0-byte build log (zero
        #    warnings, zero errors) and llvm-nm shows the archive defines
        #    _krw_zone_bucket_for_pcb while kexploit_opa334.o references it.
        # shellcheck disable=SC2016  # eval'd command string: the expansion is the point
        # re-pinned 2026-09-27: the engine archive gained early_kread's latched refusal
# and kread_set_origin's breadcrumbs (kexploit_opa334.m, krw.m) and
# krw_zone_size.c's poison refusal, so the build log AND the archive moved.
# re-pinned 2026-09-28: kexploit_opa334.m changed again (the invalid-read latch
# now reports one caller frame - the frame-address builtin with a nonzero
# argument was a hard compile error in the debug build), and terminal/trm_shell.c
# grew tail/wc, which the W0lfTerm app compiles directly - so the archive, the
# linked app binary and its nm/string list all moved. Same object count (53).
# re-pinned 2026-12-14 (Revealer ports): the engine gained
# kexploit/worse_query_escape.m + kexploit/worse_query_policy.c (53 -> 55
# objects), so the build log, the archive and the linked W0lfTerm binary moved.
check engine_lib_build "$ROOT" 0 2f47a334df65f925c63e3c250639cbeaf3ff283eff63276ea1fdbffe41a56679 raw \
            'THEOS=${THEOS:-$HOME/theos} make libengine'
        got_ar=$(sha256sum .theos/libengine/libw0lfengine.a | cut -d' ' -f1)
        if [ "$got_ar" = c662def022c4dc88a06e5f20a1e2ed9173ef8eb1c3d849064fa8323716e053e4 ]; then
            printf 'ok   %-34s %s\n' "engine_lib_archive" "${got_ar:0:16}..."
            PASS=$((PASS + 1))
        else
            printf 'BAD  %-34s sha256=%s\n     want %s\n' "engine_lib_archive" "$got_ar" \
                c662def022c4dc88a06e5f20a1e2ed9173ef8eb1c3d849064fa8323716e053e4
            FAIL=$((FAIL + 1))
        fi
        # 2) app build: the log varies only in compile order + zip mtimes (canon
        #    mode); the linked binary is the assertion, so hash it directly.
        # Re-pinned 2026-09-27 (ICON.1 / KB.1): version label 0.23, the icon set
        # in the bundle, and the app-side keyboard - so the build log and the
        # linked binary both moved (and the nm list below grew the _term_kb_*
        # decisions plus the KB.1 selectors/strings).
        check app_ipa_build "$TERM_SRC" 0 16eb2834ca6862e9f2660180f45309cd023eacbbc882f025e753e4c6ad787919 canon \
            'bash scripts/build_ipa.sh sideload 0.24'
        got_bin=$(sha256sum "$TERM_SRC/dist/Payload/W0lfTerm.app/W0lfTerm" | cut -d' ' -f1)
        # Re-pinned 2026-09-22 (ANIM.4): the app gained the status pill (new view
        # code, new version label 0.22), so the linked binary moved.
        # re-pinned 2026-12-14 (Revealer ports): the engine archive gained the
        # worse_query objects, so the linked W0lfTerm binary moved again.
        if [ "$got_bin" = 21ba00b4991c1c36f804e9e2b32e6a7bc4630ca03c5e2f3b59da0f7c854ce946 ]; then
            printf 'ok   %-34s %s\n' "app_binary" "${got_bin:0:16}..."
            PASS=$((PASS + 1))
        else
            printf 'BAD  %-34s sha256=%s\n     want %s\n' "app_binary" "$got_bin" \
                21ba00b4991c1c36f804e9e2b32e6a7bc4630ca03c5e2f3b59da0f7c854ce946
            FAIL=$((FAIL + 1))
        fi
        # 3) the app-side static check (llvm-nm: GNU nm cannot read Mach-O)
        #    Re-pinned 2026-09-18 (BUG.7): the linked binary moved with the engine
        #    archive, and _krw_zone_bucket_for_pcb was added to the nm list so the
        #    shipped app is proved to link the zone-bucket chain the host test
        #    drives - not just to compile it.
    #    Re-pinned 2026-09-27 (BUG.8): the 0.24 rebuild moved the binary again, and
    #    the check now also proves the poisoned-state path is IN the shipped app
    #    (_kexploit_state_poisoned + _term_bridge_state_poisoned, plus the strings
    #    a reader of the log sees when the engine refuses to close the spray).
        # shellcheck disable=SC2016  # eval'd command string: the expansion is the point
        # re-pinned 2026-12-14 (Revealer ports): the static check prints the
        # linked binary's sha256, which moved with the worse_query objects.
        check app_static_symbols "$TERM_SRC" 0 b953b4ad46a54a161d863d2741da05ffa14a5a4b4d4dd4b17fc9a0031f324a7c raw \
            'BIN=dist/Payload/W0lfTerm.app/W0lfTerm
             { echo "W0lfTerm app-side static check (linked binary produced by the 0.24 rebuild)"
               echo "binary: $BIN"
               echo "sha256: $(sha256sum "$BIN" | cut -d" " -f1)"
               echo
               echo "== nm: cancel/verification symbols =="
               llvm-nm-19 "$BIN" | grep -E " _g_peV2Aborted| _probe_exit_action_for| _kexploit_request_stop| _kexploit_stop_requested| _kwrite_zone_element| _tweak_log_fsync_due| _krw_zone_bucket_for_pcb"
               echo
               echo "== nm: ANIM.1/ANIM.2/ANIM.3 decisions (term_anim.c is inside the app) =="
               llvm-nm-19 "$BIN" | grep -E " _term_caret_blinks| _term_caret_blink_interval| _term_boot_tick| _term_boot_handover| _term_boot_duration_ms| _term_boot_budget_ms| _term_boot_fits| _term_line_fade_ms| _term_line_should_fade| _term_line_fade_frame_rate| _term_clear_scroll_ms| _term_theme_crossfade_ms| _term_settings_slide| _term_should_animate"
               echo
               echo "== nm: ANIM.4 pill decisions (term_anim.c) + the bridge it reads through =="
               llvm-nm-19 "$BIN" | grep -E " _term_pill_state_for| _term_pill_visible| _term_pill_title| _term_pill_detail| _term_pill_pulses| _term_pill_pulse_secs| _term_pill_pulse_floor| _term_pill_refresh_secs| _term_bridge_pill_telemetry| _term_bridge_pill_note_cancel| _kexploit_scan_offset"
               echo
               echo "== nm: KB.1 keyboard decisions (term_anim.c) =="
               llvm-nm-19 "$BIN" | grep -E " _term_kb_height| _term_kb_row_height| _term_kb_key_width| _term_kb_size_name| _term_kb_row_count| _term_kb_system_height| _term_kb_system_key_height| _term_kb_pad| _term_kb_row_gap"
               echo
               echo "== nm: BUG.8 poisoned-state wiring (the engine bit + the bridge call) =="
               llvm-nm-19 "$BIN" | grep -E " _kexploit_state_poisoned| _term_bridge_state_poisoned"
               echo
               echo "== nm: G3.3 shell tail/wc (terminal/trm_shell.c is inside the app) =="
               llvm-nm-19 "$BIN" | grep -E " _cmd_tail| _cmd_wc"
               echo
               echo "== strings markers (count) =="
               for m in cancel "pe_v2 scan stopped on request" "no kernel writes" "zero kernel writes" "measured by kwrite_counter" beginBootSequence skipBootSequence wolf_art fadeTick endLineFade CANCELLED "no position yet" "no read landed" "pillPulse" customKbToggled "Custom keyboard" "Keyboard size" SHIFT "sockets LEAKED" "inert-field round trip" "poisoned kernel state" "Reboot the phone to clear it" "tail [-n N] <file>" "wc [-l] [-w] [-c] <file>"; do
                   printf "  %-34s %s\n" "$m" "$(strings -a "$BIN" | grep -cF "$m")"
               done
               echo
               echo "== ANIM.3 bundled art vs the tree the Makefile copies from =="
               shipped_art=$(sha256sum dist/Payload/W0lfTerm.app/wolf_art.txt | cut -d" " -f1)
               source_art=$(sha256sum "$ROOT/scripts/wolf_art.txt" | cut -d" " -f1)
               echo "shipped wolf_art.txt: $shipped_art"
               echo "source  wolf_art.txt: $source_art"
               echo "bundled art is the art this tree tests"
               cmp -s dist/Payload/W0lfTerm.app/wolf_art.txt "$ROOT/scripts/wolf_art.txt" || { echo "DRIFT: the bundled art is not the tested art"; exit 1; } }'
    fi
fi

printf '\nhost verification: %d ok, %d drift\n' "$PASS" "$FAIL"
[ "$FAIL" = 0 ] || exit 1