# W0lfSword

**iOS kernel research toolkit and Filza tweak, paired with an offline Linux/macOS host CLI.**

[![Version](https://img.shields.io/badge/version-1.5.0-blue?style=flat-square)](https://github.com/kaffeindecaf/W0lfSword/releases)
[![iOS](https://img.shields.io/badge/iOS-17.0--26.0.1-lightgrey?style=flat-square)](#compatibility)
[![Host](https://img.shields.io/badge/host-Linux%20%7C%20macOS-lightgrey?style=flat-square)](#host-tools)
[![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)

W0lfSword pairs an iOS Filza tweak (`FilzaApplySandboxExt.dylib`) with a host-side CLI (`./W0lfSword`) for kernelcache analysis, offset tracking, panic triage, and device deployment. On supported builds it uses DarkSword (`CVE-2025-43520`) for kernel R/W, sandbox escape, and SSV bypass writes inside Filza; on Linux or macOS, the host tools work completely offline without a phone attached.

> **Test devices only.** The kernel stage can panic a device; rebooting clears in-memory patches, while filesystem writes persist. W0lfSword requires your own copy of Filza and is not a jailbreak or recovery tool.

---

## Quick start

```bash
git clone https://github.com/kaffeindecaf/W0lfSword.git
cd W0lfSword
./W0lfSword commands      # full CLI index (or run ./W0lfSword for the menu)
```

For device builds, install the toolchain (`sudo ./W0lfSword setup` on Linux, or `./W0lfSword setup` without `sudo` on macOS) and check your target:

```bash
./W0lfSword doctor
./W0lfSword exploits iPhone14,7 26.0.1   # replace with your model and iOS version
```

**Deploying to a test device:**
- **Jailbroken (Filza + OpenSSH):** start with `sudo ./W0lfSword adderall --safe` (UI hooks only, skips kernel stage; add `--usb` for USB transport).
- **Non-jailbroken (iOS 18.0-26.0.1):** run `./W0lfSword explain nojailbreak` for the USB install workflow (requires your own Filza IPA; can run the kernel stage).

---

## Compatibility

| iOS range | SoCs | Path | Notes |
| --- | --- | --- | --- |
| `17.0 - 26.0.1` | A12 - A17 | `pe_v1` | DarkSword kernel R/W + sandbox escape + SSV |
| `18.0 - 26.0.1` | A18 | `pe_v2` | DarkSword kernel R/W + sandbox escape + SSV |
| `26.1+` | All | Userspace / host | DarkSword patched in iOS 26.1; check `./W0lfSword exploits <model> [ios]` |
| `iPhone18,*` | A19 (MIE) | Unsupported | Memory Integrity Enforcement hardware |

- **Staged safety mode (`W0LF_TEST_MODE=1`):** defaults to readonly offset checks before stepping up to a write probe and full chain.
- **After a panic:** pull crash logs before retrying so a later panic does not overwrite them. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for component limits.

---

## Host tools

All commands below run on Linux or macOS without modifying a phone. Use `./W0lfSword explain <command>` for full options.

| Command | Description |
| --- | --- |
| `./W0lfSword doctor [--json]` | Verify toolchain and emit a machine-readable `ProductType@Build` compatibility report |
| `./W0lfSword offsets` | Inspect kernel struct offset coverage across iOS builds |
| `./W0lfSword kernelcache` | Extract kernelcaches, resolve offsets with XPF, or diff two builds |
| `./W0lfSword diffs` / `drift` | Query `blacktop/ipsw-diffs` build deltas and flag offsets needing re-verification |
| `./W0lfSword kcwatch` | Watch new iOS releases and report offset changes |
| `./W0lfSword panic analyze <file>` | Classify a saved `.ips` panic log (add `--bundle <out.json>` for redacted export) |
| `./W0lfSword panic usb [udid]` | Copy `panic-full` logs over USB into `.w0lfsword/panics/` with originals kept on device (`--backend libimobiledevice\|pymobiledevice3`, `--bundle <out.json>`) |
| `./W0lfSword cve [filter]` / `chains` | Search the CVE and attack-chain catalogs |
| `./W0lfSword airlift` | AirLift Books-sync PoC (`--make-only <dir>` on any OS; `--device <udid>` on macOS) |

**Additional host utilities:**
- **USB panic collection:** unlock a trusted device and run `./W0lfSword panic usb` (requires `idevice_id` and `idevicecrashreport` with `--keep` and `--filter`, or `--backend pymobiledevice3`). Deduplicates repeat imports; view saved logs with `./W0lfSword panic list`.
- **Side-by-side file diff:** `bash scripts/file_diff.sh before.plist after.plist` (exits `0` identical, `1` different, `2` error).
- **Research & fuzzers:** see [research/README.md](research/README.md) (`poc`, `poclab`, and `fuzz` target a live device; read their help first).

---

## Architecture

When Filza launches, `FilzaApplySandboxExt.dylib` installs UI hooks (live logging, plus padlock bypass on jailbroken builds) and schedules the exploit runner. On the full path:

```text
Filza launch -> UI hooks -> DarkSword (ICMPv6 spray + IOSurface OOB)
  -> kread/kwrite -> sandbox extension patch (4-daemon borrow fallback)
  -> SSV vnode v_data redirect -> normal Filza file operations
```

<p>
  <a href="W0lfSwordArchitecture.png"><img src="W0lfSwordArchitecture.png" width="48%" alt="W0lfSword component architecture"></a>
  <a href="W0lfSwordChain.png"><img src="W0lfSwordChain.png" width="48%" alt="W0lfSword exploit chain"></a>
</p>

---

## Building and verification

Requires Theos, `clang`, an iPhoneOS SDK, and `dpkg-deb` (full macOS/Linux/iOS setup in [BUILD.md](BUILD.md)).

```bash
make package                          # debug .deb
make package FINALPACKAGE=1 DEBUG=0   # stripped release .deb (KPRINTF compiled out)
make libengine                        # shared static engine archive (libw0lfengine.a)
bash scripts/build_hub_ipa.sh trollstore 1.0 --release   # standalone W0lfSword Hub IPA
```

Host verification (no device required):

```bash
./W0lfSword audit
bash scripts/check_host_verification.sh   # add --with-builds for Theos cross-builds
bash scripts/regression.sh --skip-build
```

<details>
<summary><strong>Repository layout & docs</strong></summary>

```text
W0lfSword                 main CLI and interactive menu
Tweak.m                   tweak entry point, Filza hooks, retry loop
TweakExploit.m            exploit sequencing and staged safety modes
sandbox_escape.m          kernel sandbox extension patching
FilzaPadlockBypass.xm     Filza padlock UI hooks (jailbroken builds)
kexploit/                 DarkSword (pe_v1/pe_v2), krw, offsets, vnode, RemoteCall
SSV/                      sealed system volume vnode bypass helpers
XPF/, kpf/                XPF/ChOma kernelcache patchfinder
terminal/                 in-process shell and post-escape probes
mobilegestalt/, sbtweak/  MobileGestalt editor and SpringBoard RemoteCall driver
tweaks/                   tweak catalog and Logos templates
pocs/hub_shell/           W0lfSword Hub standalone test-harness app
research/, pocs/          fuzzing harness, kernelcache notes, PoCs
docs/                     threat model, offset resolution guide, glossary
scripts/, tests/          host tooling, verification scripts, host unit tests
```

- [BUILD.md](BUILD.md) - Theos setup and build variants
- [TESTING.md](TESTING.md) - Testing procedures
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) - Per-component fragility and limits
- [docs/OFFSET_RESOLUTION_GUIDE.md](docs/OFFSET_RESOLUTION_GUIDE.md) - Adding offsets for new iOS builds
- [pocs/hub_shell/README.md](pocs/hub_shell/README.md) - Standalone W0lfSword Hub test-harness app
- [research/README.md](research/README.md) - Kernelcache notes, fuzzers, and PoCs
- [ROADMAP.md](ROADMAP.md) - Open work and verification history

</details>

---

## Credits

- [Huy Nguyen](https://github.com/34306/) - FilzaJailedDS
- [wh1te4ever](https://github.com/wh1te4ever/) - DarkSword exploit and XPF offset engine
- [opa334](https://github.com/opa334/) - XPF, kernel R/W primitives, sandbox structures
- [khanhduytran0](https://github.com/khanhduytran0/) - sandbox hook token technique
- [CrazyMind90](https://github.com/CrazyMind90/) - sandbox token acquisition
- [XEmaz](https://x.com/XEmaz_) - SSV bypass and Filza hooks
- [kaffeindecaf](https://github.com/kaffeindecaf/) - W0lfSword integration, device support, host tooling
- [forcequitOS](https://github.com/forcequitOS) - worse_query (GPL-3.0) and Lightshield (MIT) ports
- [0xJohnny](https://github.com/0xjohnnydev) - AirLift Books-sync PoC (MIT)
- [htrowii](https://github.com/hrtowii) - authd_nday CVE-2026-112430 PoC reference
- [SerotoninApp/Serotonin](https://github.com/SerotoninApp/Serotonin) - launchd namecache reference port

Licensed under the [MIT License](LICENSE). Third-party code remains under its original licenses.

```text
                         .d$$b
                       .' TO$;\
                      /  : TP._;
                     / _.;  :Tb|
                    /   /   ;j$j
                _.-"       d$$$$
              .' ..       d$$$$;
             /  /P'      d$$$$P. |\
            /   "      .d$$$P' |\^"l
          .'           `T$P^""""""  :
      ._.'      _.'                ;
   `-.-".-'-' ._.       _.-"    .-"
 `.-" _____  ._              .-"
-.(g$$$$$$$b.              .'
  ""^^T$$$P^)            .(:
    _/  -"  /.'         /:/;
 ._.'-'`-'  ")/         /;/;
`-.-"..--""   " /         /  ;
.-" ..--""        -'          :
..--""--.-"         (\      .-(\
  ..--""              `-\(\\/;`
    _.                      :
                            ;`-
                           :\
                           ;
```
