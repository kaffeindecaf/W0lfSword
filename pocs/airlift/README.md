# AirLift — AirTraffic Books-sync sandbox escape (iOS 27.0)

Ported from [0xjohnnydev/airlift](https://github.com/0xjohnnydev/airlift)
(MIT, Copyright 2026 Johnny Franks). Upstream documents an AirTraffic sandbox
escape on iOS 27.0 build `24A437` (iPhone 19,2): a Book asset's Persistent ID
becomes the source path and `FileComplete.AssetPath` the destination under
`/var/mobile/Media`. The destination check only looks at the path string, so a
relative symlink inside the extracted ZIP is moved into Media and then used to
move a canary file out to `/var/tmp`.

W0lfSword keeps the upstream cleanroom PoC in this directory:

- `host.m` — the macOS helper that talks to MobileDevice.framework,
  AirTrafficHost.framework, StreamingZip and AFC. Build with `make -C pocs/airlift`
  on macOS (`xcrun clang` + the private framework binaries).
- `scripts/airlift_poc.py` — cross-platform port of `cleanroom/poc.py`:
  ZIP/Books.plist generation (the Apple `0x5A53` StreamingZip extra field and
  the relative symlink chain), preflight/stage/sync/finish orchestration, and
  the JSON result shape.

## Usage

```bash
# Generate the ZIP + Books.plist inputs without a Mac (works on Linux)
./W0lfSword airlift --make-only /tmp/airlift-inputs

# Run against a paired iPhone from macOS
./W0lfSword airlift --device <UDID>
```

The upstream host gate only accepts iOS 27.0 (24A437). W0lfSword added an
`AIRLIFT_ALLOW_UNTESTED_BUILD=1` env override in `host.m`, exposed as
`--allow-untested-build`, so the same wire protocol can be attempted on other
27.x builds (for example the connected iPhone 11 Pro Max on iOS 27.2 / 24B119).
That path is **untested upstream** and the PoC still refuses to run when the
Books/Sync state or generated names are not clean.

## Device notes (iOS 27.2, iPhone12,5)

A read-only AFC check on the connected iOS 27.2 device shows `/Books`,
`/Books/Sync` and `/Books/MetadataStore` already exist in Media and no
`/Airlock` directory is present. The host PoC preflights exactly those paths
and refuses to stage if existing Books state could be disturbed, so the
`preflight` step is the first thing to inspect on a real run.

`streamingzip_check.py` (run with pymobiledevice3's Python interpreter) was
run against the connected iPhone 12,5 on iOS 27.2: `com.apple.streaming_zip_conduit`
accepted the generated archive (`{"Status": "DataComplete"}`), extracted
`a/b/c/jump` as a symlink with `LinkTarget = ../../../var/tmp`, and the
`payload` bytes matched exactly. The staged `/var/mobile/Media/cl-src-<token>`
directory was removed via AFC afterwards (`cleanupComplete: true`). No Books
state was touched.
