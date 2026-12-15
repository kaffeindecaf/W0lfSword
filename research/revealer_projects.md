# Revealer Project upstreams — inspection and integration

Source index: <https://revealer.info/> (fetched 2026-12-14). Every GitHub
repository linked from the page was cloned and inspected:

| Upstream | License | What it is | W0lfSword integration |
|---|---|---|---|
| [0xjohnnydev/airlift](https://github.com/0xjohnnydev/airlift) | MIT | AirTraffic Books-sync sandbox escape, iOS 27.0 (24A437) | `scripts/airlift_poc.py`, `pocs/airlift/` (host.m + Makefile + README), `./W0lfSword airlift`, matrix/CVE rows |
| [forcequitOS/worse_query](https://github.com/forcequitOS/worse_query) | GPL-3.0 | containermanagerd App Group `Library/Caches` symlink escape, iOS 26.0–26.7.2 / 27.2 | `kexploit/worse_query_escape.{h,m}`, `kexploit/worse_query_policy.{h,c}`, host test, tweak fallback, Hub app probe + App Group entitlement, matrix/CVE rows |
| [forcequitOS/Lightshield](https://github.com/forcequitOS/Lightshield) | MIT | WebKit JIT-disable tweak (Lockdown Mode-lite), iOS 15+ | `tweaks/templates/lightshield.xm`, catalog row `lightshield`, `tweaks/parity.md` |
| [SerotoninApp/Serotonin](https://github.com/SerotoninApp/Serotonin) | see upstream | iOS 16 semi-jailbreak (kfd + launchd namecache patch) | Reference port in `pocs/serotonin/` (launchd namecache swap), research notes below |
| [hrtowii/authd_nday](https://github.com/hrtowii/authd_nday) | no license file | macOS authd rules-engine local root (CVE-2026-112430) | `pocs/authd_nday/` PoC + README, CVE catalog row |
| [zword.to](https://zword.to) (site link, not GitHub) | — | Open-source reverse-engineering engine for AI agents | Noted as a tool reference; not vendored |

## worse_query (iOS 26.0–26.7.2 / 27.2)

Upstream: `worse_query()` replaces the caller's App Group
`Library/Caches` directory with a symlink to `target`, then asks
containermanagerd for a class-7 App Group container part 3 (Library/Caches)
with `container_query_*`. The kernel resolves the symlink when issuing the
sandbox extension, so the consumed extension covers the symlink target:
`/var/mobile/Containers/Data/Application`, `.../InternalDaemon`,
`.../PluginKitPlugin`, `.../Shared/AppGroup`, and on iOS 27
`/var/containers/Data/System` and `/var/containers/Shared/SystemGroup`.
`pathleak()` brute-forces inodes with `fsgetpath(2)` to enumerate paths.

W0lfSword port (`kexploit/worse_query_escape.{h,m}`):

- Reuses the existing `mcm_api` dlopen bridge (`kexploit/mcm_bridge.m`) for
  `container_query_create`, `container_query_set_class`,
  `container_query_set_group_identifiers`, `container_query_operation_set_part`,
  `container_query_operation_set_flags`, `container_query_get_single_result`,
  `container_copy_sandbox_token`, and resolves
  `sandbox_extension_consume`/`release` via `dlsym(RTLD_DEFAULT, ...)`.
- Keeps upstream's error vocabulary (`0`/`-1..-6`/`-255`) and cleans up the
  symlink + recreates `Library/Caches` after every query.
- `worse_query_policy.c` holds the host-testable decisions: iOS 26 App Group
  targets use flags `0x0000000800000000`, iOS 27 uses `0x0000008000000000`
  (the same selection upstream's `ContentView.swift` makes:
  `path.contains("/var/mobile/Containers/Shared/AppGroup") && major == 26`).
- `worse_query_pathleak(path, 0)` derives the inode bound from a temporary
  file's `st_ino` like the upstream UI, then returns a newline list.
- `worse_query_probe()` tries the six upstream paths, logs child counts and
  up to three `com.apple.containermanager.identifier` values for AppGroup, and
  releases every handle.

Wiring:

- Tweak fallback after the kernel retries are exhausted (`TweakExploit.m`):
  `userspace_container_probe(); bad_query_probe(); worse_query_probe(...)`.
- Engine archive + tweak build: `Makefile`, `scripts/build_libengine.sh`.
- Hub app: `pocs/hub_shell/AppDelegate.m` runs the probe and shows
  `worse_query: ...`; `scripts/build_hub_ipa.sh` adds
  `com.apple.security.application-groups = [group.com.kaffeindecaf.w0lfsword]`.
  Where the entitlement is not granted the probe skips cleanly.
- CLI: exploit matrix row `worse_query` (26.7–27.2), chain selector picks it
  after `bad_query`, `exploits` table row, `chains a` detail, CVE catalog row,
  `scripts/test_chain_select.sh` cases for 26.7 and 27.2.

Host verification: `bash scripts/run_worse_query_policy_host_test.sh`
(22 checks) covers the flag decision + error vocabulary. Runtime requires an
App Group entitlement on a device; see the device notes below.

## AirLift (iOS 27.0 build 24A437)

Upstream: a Book asset's Persistent ID becomes the source path and
`FileComplete.AssetPath` the destination under `/var/mobile/Media`. The
destination check only inspects the path string; a relative symlink inside
the StreamingZip-extracted archive is moved into Media, then used to move a
canary file to `/var/tmp`, and the canary is moved back into Media for AFC
readback. Upstream tested on an iPhone 18 Pro (iPhone19,2).

W0lfSword port:

- `scripts/airlift_poc.py` — cross-platform Python port of
  `cleanroom/poc.py`: `make_archive()` (Apple StreamingZip extra field
  `0x5A53`, relative symlink `a/b/c/jump -> ../../../var/tmp`),
  `make_books()`, `build_inputs()` (`--make-only DIR`) and the
  preflight/stage/sync/finish orchestration.
- `pocs/airlift/host.m` + `Makefile` + `LICENSE` — vendored macOS helper
  (MobileDevice.framework + AirTrafficHost.framework, StreamingZip + AFC).
  Added `AIRLIFT_ALLOW_UNTESTED_BUILD=1` (CLI `--allow-untested-build`) to
  bypass the upstream 27.0/24A437 gate for other 27.x builds.
- `./W0lfSword airlift` CLI command (`scripts/airlift_poc.py`); see
  `explain airlift`.

Device notes (iPhone12,5 / iOS 27.2 / 24B119, read-only AFC):
`/Books`, `/Books/Sync`, `/Books/MetadataStore` already exist in Media and
`/Airlock` does not. The host preflight refuses to stage when existing Books
files are present; the device run also needs a macOS host, so this workspace
(Linux) can only generate/verify the inputs and document the device state.

On-device StreamingZip validation (`pocs/airlift/streamingzip_check.py`, run
with pymobiledevice3's interpreter): `com.apple.streaming_zip_conduit`
replied `{"Status": "DataComplete"}` for the generated archive, extracted
`a/b/c/jump` as `S_IFLNK` with `LinkTarget = ../../../var/tmp`, and the
`payload` bytes matched the canary exactly (78 bytes); the staged
`/var/mobile/Media/cl-src-<token>` tree was removed via AFC
(`cleanupComplete: true`). No Books state was touched.

## Lightshield (WebKit JIT disable)

Upstream hooks `_WKProcessPoolConfiguration -init` and
`-setJITEnabled:` and forces `NO` when enabled. The upstream tweak uses
libSandy to read `/var/mobile/Library/Preferences/cc.forcequit.lightshield.plist`.
W0lfSword port `tweaks/templates/lightshield.xm` uses
`CFPreferencesCopyAppValue` for the same domain (`cc.forcequit.lightshield`,
key `enabled`, default true), so the catalog build needs no libSandy
dependency. Catalog row `lightshield` targets `com.apple.WebKit`, iOS
15.0–27.2, jailbreak-required, `required_exploit: userspace`.

## authd_nday (CVE-2026-112430, macOS only)

Upstream: `authd` rules engine. `config.add.` is class ALLOW, so a process can
add `R1 = {class:user, group:admin, shared:true, mechanisms:[builtin:authenticate]}`;
`credentialsProvided` is set before `checkpw_internal` runs and never cleared
on failure; the mechanism is skipped and a credential is fabricated for the
client-named admin user. One `AuthorizationCopyRights` call grants
`system.privilege.admin` with any password. Affected macOS 26.5.1; patched
in 27.2; macOS-only, not applicable to the iOS 27.2 device.

W0lfSword keeps the PoC in `pocs/authd_nday/` (`poc_authd_ruleskip.c`,
`poc.sh`, `README.md`) and records `CVE-2026-112430` in the CVE catalog.

## Serotonin (iOS 16 semi-jailbreak)

Inspected `usprebooter/` (kfd + vnode helpers), `RootHelperSample/` (launchd
shim + entitlements), `troller.m` (userspace reboot via mmaintenanced) and
`overwriter.m`. The reusable piece is `fun/vnode.m`'s `SwitchSysBin()`:
walk `/sbin`'s vnode namecache children, find `launchd`, and overwrite the
namecache entry's `nc_vp` / `nc_vid` with a patched launchd vnode (plus a
holdcount bump) so lookups resolve to the replacement binary.

W0lfSword already has vnode namecache walking
(`kexploit/vnode.m: vnode_get_child_vnode`) and its kernel path starts at
iOS 17.0, while Serotonin's hardcoded namecache field offsets and kfd
offsets target iOS 16. The snippet is ported as a documented reference in
`pocs/serotonin/launchd_namecache_swap.c` (not linked into the 17–26
engine) rather than adding unverified kernel writes for an unsupported OS.

## Zword

`zword.to` is an external reverse-engineering engine (not a GitHub repo on
the page); recorded here as a tool reference, not vendored.

## Device validation — iPhone 11 Pro Max (iPhone12,5), iOS 27.2 (24B119)

See `docs/verification/2026-12-14-revealer/README.md` for the commands and
outputs captured on the connected device. Summary: host-side worse_query
policy test 22/22, engine/tweak/Hub builds clean, Hub IPA carries the App
Group entitlement, and the device is a clean non-jailbroken iOS 27.2 unit
with no Filza/TrollStore (so an App Group-granted app install is the
remaining gate for the on-device worse_query run).
