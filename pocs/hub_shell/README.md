# W0lfSword Hub shell

The in-repo test-harness app for the kernel engine. Built with the Theos
application target, so it builds on Linux with no Xcode and no macOS.

Why it exists: the tweak is the production path, but it needs Filza plus a
sideload or a jailbreak to run. A plain app can link the same engine and
report what it sees from an ordinary sideload, which is the cheap way to try
engine changes on a device.

State: builds and links the engine on Linux (checked by `scripts/regression.sh`
since L8.2) and all pure-C pieces are host-tested. It has not run on hardware
yet, so nothing in this folder is device-verified. `pocs/hub_shell/` is a real
directory in the repo, but think of it as a shell with probes and a runner, not
a product.

## Scope (L1.4)

v1 is a test harness, not a jailbreak:

- no boot-time injection, no launch daemons, no persistence. Everything runs
  while the app is open and leaves only its own flag files under
  `Library/Application Support/` (crash counter, success flag, disable flag,
  safe-mode flag), its reports/logs under `Documents/`, and the optional
  `Documents/crash/` drop folder.
- the exploit runner never auto-runs: auto-run is OFF by default, the mode
  starts at `wolf_test_mode=0` (staged safety gate: readonly check -> light
  probe -> full chain), and a plain-English confirmation alert is required
  before any run. Kernel work is refused when the panic guard is disabled,
  safe mode is on, or the kernel state is poisoned.
- kernel work is gated by the panic guard: three launches without a proven
  success disable every kernel probe, and the disable flag has to be removed by
  hand. A gated probe reports `disabled (panic guard)` instead of touching
  kernel memory.
- on launch the app logs its environment and runs the safe userspace probe
  suite + panic-dir scan once so the first run produces a complete `hub.log`;
  kernel rows inside that suite remain gated/skipped until the exploit has
  completed.

## What works today

- **build path** (L2.1): Theos application target, `arm64`, iOS 15.0 minimum,
  bundle id `com.kaffeindecaf.w0lfswordhubshell`, display name `W0lfSword Hub`.
- **engine link** (L2.2/L3.3): the app links `.theos/libengine/libw0lfengine.a`
  and calls `kexploit_opa334()`, `kread64()`, `sandbox_escape()`,
  `patch_sandbox_ext()` with the tweak's own error codes.
- **offsets at boot** (L3.1): picks the highest `offsets.json` threshold that is
  <= the running iOS and prints it with the offset count and `itk_space`. A
  version with no threshold prints `unsupported iOS <x.y>` instead of guessing.
  The engine's kernel gate is `17.0..<26.1`; the device panel reports the chosen
  table AND whether that gate is open or closed.
- **kernel r/w status** (L5.2): `kread64` smoke test on the pid field of its own
  proc -> `live`, or `not acquired (exploit not run)`.
- **credentials** (L5.1): reads `uid`/`gid`/`groups[0]` back through
  `proc_ro -> ucred` -> `root:wheel active` or `user creds (uid=.. gid=..)`.
- **panic guard** (L7.2): the A3.1 crash counter ported to app-scoped flag
  files. Registers each launch, resets the counter when a run proves the
  exploit completed.
- **safe mode** (L4.3): in-app switch writes `hub_safe_mode`; kernel-facing
  probes report `skipped (safe mode)` and the suite can be re-run to show the
  boundary.
- **icon + launch screen** (L2.6): eight iPhone icon PNGs in `Resources/`
  (`AppIcon29x29`/`40x40`/`60x60` at @2x/@3x, the repo's wolf art), declared
  through `CFBundleIcons`, plus a system launch screen (`UILaunchScreen`) and
  `UIUserInterfaceStyle = Dark` so the launch screen and the system chrome
  match the app's hardcoded black UI. No asset catalog: `actool` and `ibtool`
  need Xcode. Regenerate with
  `python3 scripts/make_wolf_icon.py pocs/hub_shell/Resources phone`.
- **release build** (L8.3): `scripts/build_hub_ipa.sh trollstore 1.0 --release`
  rebuilds the engine at `DEBUG=0` and the app at `FINALPACKAGE=1`, verifies the
  shipped binary carries no `KPRINTF` marker, and writes
  `.w0lfsword/dist/W0lfSwordHub-1.0-trollstore-release.ipa`.
- **sandbox-escape boundary suite** (L4.1-L4.4): `hub_suite.{h,c}` runs 5
  boundary probes (`/var/tmp` R/W, app `Documents` R/W,
  `/System/Library/.w0lf_probe` SSV write, `/etc/master.passwd` permission
  read, `check_sandbox_var_rw()`) sequentially, each on its own worker thread
  with a timeout. Results export to
  `Library/Application Support/hub_suite_report.{json,txt}` and open through the
  Probes-tab share sheet.
- **log store + viewer** (L3.5/L6.3): the app installs `hub_log_hook_sink()`
  through `tweak_log_set_hook()`, so every engine / probe / runner / shell line
  reaches the app. The legacy 128-line ring is kept byte-stable for the L3.5
  host contract; the UI/export path uses a 1024-line timestamped verbose ring
  (`hub_log_view_*`). The Logs tab shows a scrollable stream with severity
  colors and line counts. Search matches text regardless of case, Pause freezes
  the view while collection continues, and Latest jumps to the end of the current
  view. Live refresh runs while the tab is visible.
  Export saves the full log to `Documents/hub.log` and
  `Library/Application Support/hub.log` and reports the result. The app also
  flushes both files periodically and when it enters the background or exits.
- **exploit runner** (L6.1): Exploit tab has Auto / pe_v1 / pe_v2 selection,
  Run/Stop controls, the A3.2 retry ladder (up to 5 attempts with memory-settle
  delays `12 + attempt*4` seconds; escape retries up to 5 times in 3s steps),
  and live status (`spraying/racing`, `racing (reads landed)`, `escaped`,
  error codes). `engine_stubs.m` now keeps real atomic
  status/attempt/cycle state, logs every transition, and notifies the UI.
  Stop sets the UI flag and calls `kexploit_request_stop()`. Success calls
  `hub_guard_mark_success()` when `exploit_is_done()`. The runner pre-checks the
  engine's offset gate: on iOS 27.2 (kernel gate closed / DarkSword patched at
  26.1+) it fails cleanly with a clear `unsupported` message and does not call
  the engine, so it cannot hang or panic.
- **kernel info panel** (L6.2): shows kernel name/release/version and, after
  resolution, base/slide. In DEBUG builds the raw values are shown; in release
  builds both fields and the report show `hidden (release build)`.
- **SSV bypass panel** (L5.3): runs the before/after SSV-protected write test
  on `/System/Library/.w0lf_probe`, then (only when `exploit_is_done()` and the
  panic guard/safe mode allow) calls `patch_sandbox_ext()` and
  `check_sandbox_var_rw()` and repeats the write test. On a non-escaped device
  it reports a clear `unavailable (non-escaped device)` state and still shows
  the before result.
- **privilege escalation suite** (L5.4): per-test rows for ucred
  patch/readback (`sandbox_escape_read_posix_creds`), sandbox escape status
  (`check_sandbox_var_rw`), MCM container access (`userspace_container_probe` /
  `mcm_bridge`), bad_query traversal, worse_query with
  `WORSE_QUERY_DEFAULT_GROUP`, `/var/tmp`, `Documents`, `/etc/master.passwd`
  read, kernel r/w smoke, and SSV write. Kernel rows are skipped with an
  explicit reason unless `exploit_is_done()` and the panic guard/safe mode
  allow; userspace rows run on non-jailbroken iOS 27.2 and log clearly.
- **escalation report** (L5.5): Device tab one-screen summary (`sandbox:
  escaped/failed`, `creds: root/user`, `kernel: r/w or none`, `SSV: on/off`)
  with a `View raw log` button that jumps to the Logs tab. `Export
  hub-report.json` writes `Documents/hub-report.json` with device info,
  offsets, kernel info, guard/app-group/compatibility, runner state, escalation
  summary, SSV panel state, all probe rows, crash-scan rows, timestamps and the
  verbose log paths.
- **crash/panic viewer** (L6.4): host-testable `hub_panic.{h,c}` ports the
  essential classification from `scripts/panic_analyzer.py` (NDJSON header +
  report object, largest-object selection, malformed/multi-object handling,
  `panicString`/`ktriageinfo`/`bug_type`/exception/termination/frame symbols,
  SEP/KERNEL/MTE/USERSPACE/UNKNOWN verdicts, known CVE/BB signatures, raw text
  fallback). The Crashes tab scans the app's crash dirs, `Documents/crash/` and
  accessible CrashReporter paths, shows parsed rows, and exports
  `Documents/hub-crash-report.json`.
- **device/test matrix + verbose trace** (L8.1): Device tab shows ProductType,
  iOS version + build, `hw.machine`/SoC, kernel name/version, offsets
  threshold/coverage, panic guard/safe mode, App Group availability, and a
  compatibility verdict (kernel path supported/blocked; userspace probes
  available). Every step/result/error is logged with timestamps and step
  markers (`BOOT`, `DEVICE`, `KERNEL`, `RUNNER`, `PROBE`, `SSV`, `PANIC`,
  `LOG`, `REPORT`, `UI`, `ENGINE`, `SUMMARY`), including launch env, probe
  start/end, errno values, and UI actions.
- **worse_query probe** (REVEALER.1): runs `worse_query_probe()` with the App
  Group from `scripts/build_hub_ipa.sh`
  (`group.com.kaffeindecaf.w0lfsword`). Userspace-only; when the entitlement is
  not granted the probe reports `skipped (App Group entitlement not granted)`.

## What it does not do (yet)

- never tested on hardware (L8.1 device run/screenshots still open)
- no in-app confirm gates or limits screen beyond the runner confirmation
  (L7.1, L7.3, L7.4)
- no XPF-verified offset table beyond the generated `offsets.json` (L3.2)
- on iOS 27.2 the kernel exploit path is blocked by the engine gate
  (DarkSword patched at 26.1+); userspace probes still run, and the runner
  reports `unsupported` instead of attempting kernel work
- the L5.3 direct `/System` write test is honest: on SSV-sealed systems it may
  remain `DENIED/BLOCKED` even after `patch_sandbox_ext()` confirms
  `/private/var` rw (that panel does not invoke the kernel vnode-overwrite
  `ssv_write` path)

## Build and install

```bash
export THEOS=$HOME/theos
make libengine                          # repo root; the shared engine archive
bash scripts/build_hub_ipa.sh trollstore 1.0
```

`scripts/build_hub_ipa.sh [sideload|trollstore] [version] [--release]` does the
Theos build, writes the entitlement plist, assembles `Payload/W0lfSwordHub.app`,
signs the binary with `scripts/ldid` and zips the result to
`.w0lfsword/dist/W0lfSwordHub-<version>-<mode>[-release].ipa`. It then prints the
IPA listing, the CodeDirectory line and the entitlements it applied.

`--release` (L8.3) builds the same app for shipping: the engine archive is
rebuilt with `DEBUG=0` (`-DNDEBUG`, so `KPRINTF` address-leak logging compiles
out) into `.theos/libengine-release/`, the app builds with `FINALPACKAGE=1` and
`-Wl,-S`, and the script refuses to hand over an IPA whose shipped binary still
carries a `KPRINTF` marker. The debug archive under `.theos/libengine/` is never
touched, because the host suite pins its hash.

Two delivery modes:

- `trollstore` (primary): `get-task-allow` plus `platform-application`, which
  only TrollStore can grant. No developer account involved.
- `sideload` (secondary): `get-task-allow` only. The bundle id is an ordinary
  developer id, not `com.apple.*`, so it is registrable from a free Apple ID,
  but `platform-application` cannot be granted this way and free-account
  sideloads expire.

Signing uses the vendored Procursus `scripts/ldid`. The toolchain's bundled ldid
is a no-op stub, so a dylib or app signed with it has no code signature and dyld
refuses to load it.

## Pulling the logs back over USB

The app declares `UIFileSharingEnabled` and `LSSupportsOpeningDocumentsInPlace`
in `Resources/Info.plist`, so the Documents copies are reachable over
house_arrest/AFC after signing/running:

`pymobiledevice3 apps pull` takes three positional arguments
(`bundle_id remote_file local_file`) plus `--udid`; `--documents` scopes the
remote path to the app's `Documents/` directory. Exact working commands (using
`<udid>` and a local destination directory of your choice):

```bash
pymobiledevice3 apps pull --documents --udid <udid> \
  com.kaffeindecaf.w0lfswordhubshell Documents/hub.log research/device_logs/hub.log
pymobiledevice3 apps pull --documents --udid <udid> \
  com.kaffeindecaf.w0lfswordhubshell Documents/hub-report.json research/device_logs/hub-report.json
pymobiledevice3 apps pull --documents --udid <udid> \
  com.kaffeindecaf.w0lfswordhubshell Documents/hub-crash-report.json research/device_logs/hub-crash-report.json

# Library/Application Support/hub.log needs whole-container access:
# omit --documents (remote path is relative to the app container).
pymobiledevice3 apps pull --udid <udid> \
  com.kaffeindecaf.w0lfswordhubshell "Library/Application Support/hub.log" \
  research/device_logs/hub_appsupport.log

# Equivalent libimobiledevice route for the Documents copies:
afcclient --documents com.kaffeindecaf.w0lfswordhubshell get Documents/hub.log
```

These require the native Hub app to be installed; on a device where only a
stale home-screen icon/WebClip exists, `apps pull` fails with
`AppNotInstalledError`. `Documents/hub.log` is the timestamped verbose ring
(same content as `Library/Application Support/hub.log`, which is also written
for in-container readback). `Documents/hub-crash-report.json` is the panic
bundle, and `Documents/crash/` is a drop folder scanned by the Crashes tab.

## Host tests

```bash
bash scripts/run_hub_log_host_test.sh      # L3.5 legacy ring contract (47 checks)
bash scripts/run_hub_suite_host_test.sh    # L4.1-L4.4 suite runner (36 checks)
bash scripts/run_hub_panic_host_test.sh    # L6.4 .ips parser + L6.3 view ring (93 checks)
```

The new `tests/hub_panic_host_test.c` uses synthetic fixtures: DarkSword kernel
panic, SEP, MTE, userspace EXC_GUARD, generic userspace crash, malformed NDJSON,
multi-object NDJSON (header + report + extra), raw text panic log, directory
scan, JSON bundle escaping/export, plus the 1024-line timestamped verbose log
ring. No device, kernel or network is needed.

## Engine reuse rule

The app does not keep its own copy of engine sources. `Makefile` compiles only
`main.m`, `AppDelegate.m`, `HubController.m`, `HubUI.m`, `engine_stubs.m`,
`hub_guard.c`, `hub_log.c`, `hub_suite.c` and `hub_panic.c`, and links the
archive, so one engine fix serves the tweak, this app and the standalone
terminal app. `engine_stubs.m` supplies the tweak-only UI callbacks
(`tweak_exploit_set_cycle`, `_set_status`, `_status`, `_attempt`, `_cycle`) that
`kexploit_opa334.m` references but the archive excludes; they now keep real
atomic state and log every transition. If the engine grows another tweak-only
symbol, the link fails here on purpose: that is the signal to add a stub instead
of pulling the tweak into the app.
