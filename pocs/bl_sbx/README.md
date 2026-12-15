# bl_sbx (clean-room host tool)

Host-side reimplementation of the `itunesstored` / `bookassetd` SQLite
metadata-trust chain that yields mobile-owned file writes on unpatched iOS.
The implementation lives in `scripts/bl_sbx_chain.py` with host tests in
`tests/test_bl_sbx_chain.py`.

## Technique

Two pre-installed daemons trust SQLite metadata that is reachable from
`/var/mobile/Media`:

1. **Stage 1 — `itunesstored`.** `itunesstored` processes
   `/var/mobile/Media/Downloads/downloads.28.sqlitedb`. Its `asset` rows carry
   both a download `url` and a destination `local_path`. Rewriting the three
   `BLDatabaseManager.sqlite` rows so `local_path` points into bookassetd's
   SystemGroup container
   (`/private/var/containers/Shared/SystemGroup/<book-uuid>/Documents/BLDatabaseManager/BLDatabaseManager.sqlite*`)
   and `url` points at a host-controlled HTTP server makes `itunesstored`
   download a crafted `BLDatabaseManager.sqlite` (+ `-shm`/`-wal`) over the
   existing Books asset database.
2. **Stage 2 — `bookassetd`.** A crafted `BLDatabaseManager.sqlite` contains a
   `ZBLDOWNLOADINFO` row whose `ZPLISTPATH` points to the uploaded Media
   `com.apple.MobileGestalt.plist`, whose `ZASSETPATH` ends in
   `.zassetpath`, and whose `ZDOWNLOADID` carries relative traversal
   (`../../../../../../private/var/...`) to the final target. Restarting Books
   makes `bookassetd` follow that row and replace the mobile-owned target file
   — by default the MobileGestalt cache plist.

The tool validates the supplied MobileGestalt plist before touching the device:
`CacheVersion` must equal the device `BuildVersion`, and `CacheExtra` key
`0+nc/Udy4WNG8S+Q7a/s1A` (ThinningProductType) must equal the device
`ProductType`. It then drives the daemons with DVT process control, pushes
artifacts with AFC, and watches syslog for the `itunesstored` failure marker
(`Install complete for download: <id> result: Failed`) followed by the
`bookassetd` success marker
(`[Install-Mgr]: Marking download as [finished]`).

The primitive writes only files owned by `mobile` (SystemGroup caches,
`/var/mobile`, Media, and documented mobile-owned preference locations). It
does not give root, does not bypass SSV, and cannot replace root-owned files.

## Affected range

Per the upstream SparseBoxPlus support table (read as behavioral reference):

| iOS version | Upstream status |
| --- | --- |
| < 17.4 | not supported |
| 17.4 – 17.7.x | supported |
| 18.0 – 18.7.4 | supported |
| 18.7.5+ | not supported (verify!) |
| 26.0 – 26.1 | supported |
| 26.2 beta 1 (`23C5027f`) | supported |
| 26.2+ / `23C5033h`+ | patched / not supported |

The hard gate is the build comparison: the tool refuses unless
`BuildVersion < 23C5033h` (same byte-padded build ordering used by the
upstream device check). `26.2 beta 2` (`23C5033h`) and later builds are
rejected. Product versions `18.7.5+` and `26.2+` produce explicit warnings from
the upstream support table; the build gate remains authoritative.

**Open question — 18.7.5+ backport:** upstream marks 18.7.5+ unsupported even
though its build number can still sort below `23C5033h`. It is not settled
whether that is a backported fix or a support-matrix precaution. Treat
18.7.5+ as unverified and confirm on-device before relying on the chain.

The connected test device for this repository is iOS 27.2, which is patched;
the device path here has therefore not been exercised end-to-end on hardware.
Host-side generation, validation, patching, backups/restores, signals and the
bounded syslog flow are covered by synthetic host tests.

## Safety and backup warnings

- Use only on devices you own or are explicitly authorized to test.
- Back up before running. The tool pulls the original Media
  `Downloads/downloads.28.sqlitedb*` and Media
  `com.apple.MobileGestalt.plist` into a local work directory, copies them to
  an on-device `bl_sbx_backup_<timestamp>/` directory under Media, and
  restores them automatically if the chain fails. Keep the printed backup
  path until you have verified the device.
- The target MobileGestalt cache lives in a SystemGroup container that is not
  reachable through the Media AFC service, so it is not backed up by this
  host-side tool. Revert by restoring the original cache plist from a prior
  backup/device backup, or use the normal gestalt reset flow; an unreverted
  tweak can require a factory reset if the app is removed.
- The operation stops/kills `bookassetd`, `Books`, `itunesstored` and may
  optionally kill `backboardd` (respring). Expect a brief UI interruption.
- Device mode requires an unlocked device, a working usbmux connection,
  `pymobiledevice3`, and an RSD tunnel (admin/root may be needed, or pass
  `--rsd HOST:PORT`). `--respring` is off by default.
- Do not run on patched builds; the build gate refuses `23C5033h`+.

## Usage

### Host-only dry run (`--prepare`)

No device or `pymobiledevice3` is required. This writes patched DBs, plists
and a JSON plan (if `--book-uuid` is omitted, a zero placeholder UUID is used
so the template stays valid):

```bash
python3 scripts/bl_sbx_chain.py \
  --prepare /tmp/bl_sbx_out \
  --book-uuid 11111111-1111-1111-1111-111111111111 \
  --http-host 127.0.0.1 --http-port 8080
```

Outputs in `/tmp/bl_sbx_out`:

- `downloads.28.sqlitedb` (+ `-shm`, `-wal`) — freshly generated template
  with the three `asset` rows patched to the bookassetd container path and
  local HTTP URLs.
- `BLDatabaseManager.sqlite` (+ `-shm`, `-wal`) — freshly generated Core Data
  schema with the `ZBLDOWNLOADINFO` row carrying the target traversal.
- `iTunesMetadata.plist` — generated companion metadata plist.
- `com.apple.MobileGestalt.plist` — validated rewrite of `--mobilegestalt`,
  or a clearly marked template when none is supplied.
- `plan.json` — machine-readable plan with paths, rows, warnings and safety
  gates.

To validate a real plist against a specific device identity:

```bash
python3 scripts/bl_sbx_chain.py \
  --prepare /tmp/bl_sbx_out \
  --book-uuid 11111111-1111-1111-1111-111111111111 \
  --mobilegestalt /path/to/com.apple.MobileGestalt.plist \
  --build-version 23C5027f --product-type iPhone14,7
```

### Device dry run

```bash
python3 scripts/bl_sbx_chain.py --dry-run \
  --target /private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist \
  --mobilegestalt /path/to/com.apple.MobileGestalt.plist
```

This prints the step plan, Darwin signal numbers (`SIGSTOP=17`,
`SIGKILL=9`, `SIGCONT=19`), capped timeouts and safety gates without
importing `pymobiledevice3` or connecting to a device.

### Device run

```bash
python3 scripts/bl_sbx_chain.py --yes \
  --udid <UDID> \
  --mobilegestalt /path/to/com.apple.MobileGestalt.plist \
  --http-host <host-ip-reachable-by-device> \
  --book-uuid <bookassetd-systemgroup-uuid> \
  --target /private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist
```

- `--book-uuid` is optional: without it, the tool launches Books and waits
  (bounded) for a `bookassetd` syslog line containing
  `/Documents/BLDownloads/`; open Books and download a book to trigger it.
- `--http-host` is optional if the host IP can be detected; the server binds
  only to that explicit IP, never `0.0.0.0`/`::`.
- `--rsd HOST:PORT` uses an existing RSD tunnel; otherwise the tool starts
  `pymobiledevice3 lockdown start-tunnel --script-mode` (bounded) and cleans it
  up on exit.
- Timeouts are capped (`uuid` 120s, `failure` 120s, `success` 180s,
  `tunnel` 120s) and the HTTP server is always shut down.
- `--respring` kills `backboardd` after the success marker; default is off.

### Tests

```bash
python3 -m pytest -q tests/test_bl_sbx_chain.py
# or
bash scripts/run_bl_sbx_tests.sh
```

## Implementation provenance

This is a fresh clean-room reimplementation. The upstream `bl_sbx` repository
has no license (all rights reserved) and SparseBoxPlus is AGPL-3.0; both were
read only for behavior and protocol details. No upstream source code, SQLite
binary database assets, plist payloads or test data were copied. All SQLite
schemas and template rows are generated programmatically from the documented
schema/behavior; the MobileGestalt plist is validated and rewritten with
stdlib `plistlib`.

## Future research

- Confirm whether iOS 18.7.5+ contains a backport of the `downloads.28`
  validation fix despite its build string sorting below `23C5033h`.
- Broader mobile-owned target leads beyond the MobileGestalt cache:
  `/var/db/eligibilityd/eligibility.plist`, `/var/preferences/FeatureFlags/Global.plist`
  (documented `501:501` ownership), FairPlay state under
  `/var/mobile/Library/FairPlay/`, and other SystemGroup caches. The host
  core allowlists these roots for controlled experiments, but only the
  MobileGestalt target has been studied as the primary proof destination.
- The generated `BLDatabaseManager.sqlite` Core Data metadata and sidecar
  handling are best-effort; on-device validation on a supported (<= 26.2b1)
  build is still needed before treating the device path as production-ready.
