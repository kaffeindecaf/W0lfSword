# 2026-12-14 — Revealer Project integration + iPhone12,5 iOS 27.2 validation

Source index: <https://revealer.info/> (fetched 2026-12-14). All linked GitHub
repositories were cloned into `/tmp/opencode/revealer/` and inspected; the
integration notes live in `research/revealer_projects.md`.

## Host verification

| Command | Result | Hash / notes |
|---|---|---|
| `bash scripts/run_revealer_tests.sh` | 14 pytest passed; `checks=22 failures=0`; `WORSE_QUERY_POLICY_HOST_TEST PASS` | sha256 `6748866618ef773d285b5622aecd477572acb637727a8624f3e5750502a0eb40` |
| `bash scripts/test_chain_select.sh` | `chain selector: 29 passed, 0 failed` | sha256 `edab5d850608f42c578c45a9f7f2865ac963c0bd3158f3f1cc7973b33749102a` |
| `bash scripts/test_cve_catalog.sh` | `cve catalog: 15 passed, 0 failed` | includes `worse_query`, `airlift`, `CVE-2026-112430` |
| `bash scripts/check_host_verification.sh --with-builds` | `host verification: 25 ok, 0 drift` | pins updated for the engine/archive/app and the new `revealer_tests` entry |
| `bash scripts/regression.sh` | `Regression: 26 passed, 0 failed` | tweak `.deb` 1.5.0-30, engine 854,784 B / 55 objects, hub app built |
| `./W0lfSword audit` | `AUDIT PASSED` | 53 commands, 186 defs / 0 dead, shellcheck clean |
| `bash tweaks/build_tweak.sh lightshield` | `.deb` built | 67,264 B dylib + `com.apple.WebKit` filter plist |
| `bash scripts/build_hub_ipa.sh trollstore 1.1` | `.w0lfsword/dist/W0lfSwordHub-1.1-trollstore.ipa` | entitlements include `com.apple.security.application-groups = [group.com.kaffeindecaf.w0lfsword]` |
| `./W0lfSword airlift --make-only /tmp/opencode/airlift-inputs` | ok | archive.zip + Books.plist + expected.bin + plan.json |
| `./W0lfSword airlift --device 00008030-000D354C3A86802E` | expected refusal on Linux | "AirLift device run requires macOS (MobileDevice + AirTrafficHost private frameworks); use --make-only on this host" |
| `pymobiledevice3/bin/python pocs/airlift/streamingzip_check.py --udid 00008030-000D354C3A86802E` | rc 0 | StreamingZip `{"Status": "DataComplete"}`, `a/b/c/jump` `S_IFLNK` `LinkTarget=../../../var/tmp`, payload 78 B match, AFC cleanup complete |

## Device: iPhone 11 Pro Max (iPhone12,5), iOS 27.2 (24B119)

Connected over USB, paired, UDID `00008030-000D354C3A86802E`.

```
ProductType:    iPhone12,5
HardwareModel:  D431AP (t8030, A13)
ProductVersion: 27.2 (24B119)
CPUArchitecture: arm64e
```

- `pymobiledevice3 developer dvt device-information`: kernel-name
  `/mach.release.t8030`, CPU `a13`, 6 CPUs.
- `pymobiledevice3 apps list`: 250 apps; the only non-system (User) app is
  `com.epicgames.FortniteGame`. No Filza, no TrollStore, no W0lfSword tweak.
- SSH over `iproxy 2222 22` -> "Connection closed by 127.0.0.1 port 2222"
  (no sshd / no jailbreak).
- `pymobiledevice3 mounter auto-mount`: DeveloperDiskImage mounted
  successfully (personalized image ProductBuildVersion 27B52; pymobiledevice3
  warns its version table is older than the device).
- `pymobiledevice3 apps install .w0lfsword/dist/W0lfSwordHub-1.1-trollstore.ipa`:
  `ApplicationVerificationFailed: Failed to verify code signature ... 0xe800801c
  (No code signature found.)` — same with `--developer`. The Hub IPA is
  ldid-signed with `get-task-allow`, `platform-application` and the App Group
  entitlement; a clean non-jailbroken iOS 27.2 device requires a valid Apple
  signing identity/provisioning profile that grants the App Group, so the
  on-device worse_query runtime probe remains blocked (ROADMAP `REVEALER.7`).
- AFC (read-only, `/var/mobile/Media`):
  - `/Books`, `/Books/Sync`, `/Books/Sync/Database`, `/Books/Sync/Artwork`,
    `/Books/MetadataStore/BookMetadataStore.sqlite` exist.
  - `/Books/Sync/Database` is empty; `/Books/Books.plist` and
    `/Books/Sync/Books.plist` are not present.
  - `/Airlock` is absent.
  This is the AirLift preflight picture: the Books directories already exist
  (preflight records them as pre-existing and restores their existence), the
  tracked Books files are absent, and the StreamingZip staging dir is absent.

## On-device AirLift StreamingZip check (iOS 27.2)

`pocs/airlift/streamingzip_check.py` generated a fresh `cl-src-<token>` archive
and sent it to `com.apple.streaming_zip_conduit` over the lockdown service:

```
zipReply: {"Status": "DataComplete"}
stat cl-src-<token>/a/b/c/jump: S_IFLNK, st_size 16, LinkTarget "../../../var/tmp"
stat cl-src-<token>/payload:    S_IFREG, st_size 78
payloadMatches: True
sourceListing: ["META-INF", "a", "payload", "var"]
cleanupComplete: True (AFC rm, no failures)
```

So the AirLift archive format (Apple `0x5A53` extra field + relative symlink)
is accepted and extracted by StreamingZip on iOS 27.2. The full AirLift chain
still needs the macOS AirTrafficHost/Books-sync host (stage/sync/finish), which
this Linux host cannot run; no Books state was modified by this check.

## What was not run

- worse_query runtime escape on the device (no validly signed App Group app
  install; ldid-only IPA rejected).
- AirLift full Books-sync device run (host helper requires macOS private
  frameworks; only the StreamingZip stage was validated on-device).
- authd_nday (macOS-only CVE; the connected device is iOS).
