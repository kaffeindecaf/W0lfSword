# W0lfSword

Filza tweak (`FilzaApplySandboxExt.dylib`) and host CLI for iOS kernel research.

On supported iOS builds it runs DarkSword (`CVE-2025-43520`) for kernel R/W, sandbox escape, and SSV writes inside Filza. On Linux or macOS, the same CLI handles offline XPF offset resolution, kernelcache diffing, panic triage, and CVE lookups without a phone plugged in.

Use a test device you own. The kernel stage can panic a phone; rebooting clears in-memory patches, while anything written to disk stays. W0lfSword needs your own copy of Filza and is not a jailbreak or recovery tool.

<br>

## Quick start

```bash
git clone https://github.com/kaffeindecaf/W0lfSword.git
cd W0lfSword
./W0lfSword            # interactive menu (or ./W0lfSword commands)
```

<br>

### Device setup

Install the build toolchain (`sudo ./W0lfSword setup` on Linux, or `./W0lfSword setup` without `sudo` on macOS), then check your environment and device combination:

```bash
./W0lfSword doctor
./W0lfSword exploits iPhone14,7 26.0.1
```

On a jailbroken test device with Filza and OpenSSH, start with `sudo ./W0lfSword adderall --safe` (installs UI hooks only and skips the kernel stage; pass `--usb` for USB instead of Wi-Fi).

On a non-jailbroken device (iOS 18.0-26.0.1), run `./W0lfSword explain nojailbreak` for the USB install flow with your own Filza IPA.

<br>

## Device support

| iOS | Hardware | Exploit path | Notes |
| --- | --- | --- | --- |
| 17.0 - 26.0.1 | A12 - A17 | `pe_v1` | DarkSword R/W, sandbox escape, SSV |
| 18.0 - 26.0.1 | A18 | `pe_v2` | DarkSword R/W, sandbox escape, SSV |
| 26.1+ | All | Userspace / host | DarkSword patched in 26.1 |
| Any | A19 (`iPhone18,*`) | Unsupported | Memory Integrity Enforcement (MIE) |

<br>

Staged builds (`W0LF_TEST_MODE=1`) default to readonly offset checks before stepping up to a write probe and the full chain. If a run panics, pull the panic log before retrying so another crash does not overwrite it. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for per-component limits.

<br>

## Host CLI

Everything here runs on Linux or macOS without modifying a phone. Run `./W0lfSword explain <command>` for flags and examples.

<br>

| Command | What it does |
| --- | --- |
| `doctor [--json]` | Checks the toolchain and prints a `ProductType@Build` compatibility report |
| `offsets` | Shows kernel struct offset coverage by iOS version |
| `kernelcache` | Extracts kernelcaches, resolves offsets with XPF, or diffs two builds |
| `diffs` / `drift` | Queries `blacktop/ipsw-diffs` deltas and flags shifted offsets |
| `kcwatch` | Checks new iOS releases for offset changes |
| `panic usb [udid]` | Copies `panic-full` logs over USB into `.w0lfsword/panics/` without deleting them from the phone |
| `panic analyze <file>` | Classifies a saved `.ips` panic log (`--bundle <out.json>` exports a redacted bundle) |
| `cve [filter]` / `chains` | Searches the CVE and attack-chain catalogs |
| `airlift` | Builds AirLift Books-sync PoC inputs (`--make-only <dir>`) or runs on macOS (`--device <udid>`) |

<br>

`panic usb` uses `libimobiledevice` (`idevice_id`, `idevicecrashreport --keep --filter`) by default and also supports `--backend pymobiledevice3` and `--bundle <out.json>`. Repeat imports are deduplicated; run `./W0lfSword panic list` to view saved logs.

For quick local text diffs, run `bash scripts/file_diff.sh before.plist after.plist` (exits `0` identical, `1` different, `2` error).

Kernelcache scripts, ImageIO fuzzers, and device-targeting PoCs live under [research/README.md](research/README.md).

<br>

## How it works

When Filza opens, `FilzaApplySandboxExt.dylib` installs its UI hooks (live log overlay, plus padlock bypass on jailbroken builds) and starts the exploit runner.

DarkSword (`ICMPv6` socket spray + `IOSurface` physical OOB) sets up `kread`/`kwrite`. From there the tweak walks `proc -> ucred -> cr_label -> sandbox` to patch Filza's sandbox extensions (falling back to borrowing extensions from system daemons), then redirects vnode `v_data` pointers so Filza's normal browser can write through SSV.

<br>

<table>
  <tr>
    <td align="center" width="50%">
      <a href="W0lfSwordArchitecture.png"><img src="W0lfSwordArchitecture.png" width="95%" alt="W0lfSword component architecture"></a>
    </td>
    <td align="center" width="50%">
      <a href="W0lfSwordChain.png"><img src="W0lfSwordChain.png" width="95%" alt="W0lfSword exploit chain"></a>
    </td>
  </tr>
</table>

<br>

## Building

Needs Theos, `clang`, an iPhoneOS SDK, and `dpkg-deb`. Full Linux, macOS, and on-device setup notes are in [BUILD.md](BUILD.md).

```bash
make package                                           # debug .deb
make package FINALPACKAGE=1 DEBUG=0                    # stripped release .deb (no KPRINTF)
make libengine                                         # shared static engine (libw0lfengine.a)
bash scripts/build_hub_ipa.sh trollstore 1.0 --release # standalone W0lfSword Hub IPA
```

<br>

### Host checks

```bash
./W0lfSword audit
bash scripts/check_host_verification.sh   # add --with-builds for Theos cross-builds
bash scripts/regression.sh --skip-build
```

<br>

## Project layout

- [BUILD.md](BUILD.md) · [TESTING.md](TESTING.md) · [ROADMAP.md](ROADMAP.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/OFFSET_RESOLUTION_GUIDE.md](docs/OFFSET_RESOLUTION_GUIDE.md)
- [pocs/hub_shell/README.md](pocs/hub_shell/README.md) (standalone W0lfSword Hub test-harness app)
- [research/README.md](research/README.md) (kernelcache tooling, fuzzers, PoCs)

<br>

<details>
<summary>Directory map</summary>

<br>

```text
W0lfSword                 CLI and interactive menu
Tweak.m                   Filza hooks, entry point, retry loop
TweakExploit.m            exploit sequencing and staged safety modes
sandbox_escape.m          kernel sandbox extension patching
FilzaPadlockBypass.xm     Filza padlock UI hooks (jailbroken builds)
kexploit/                 DarkSword (pe_v1/pe_v2), krw, offsets, vnode, RemoteCall
SSV/                      SSV vnode bypass helpers
XPF/, kpf/                XPF/ChOma kernelcache patchfinder
terminal/                 in-process shell and post-escape probes
mobilegestalt/, sbtweak/  MobileGestalt editor and SpringBoard RemoteCall driver
tweaks/                   tweak catalog and Logos templates
pocs/hub_shell/           W0lfSword Hub test-harness app
research/, pocs/          fuzzing harness, kernelcache notes, PoCs
docs/                     threat model, offset guide, glossary
scripts/, tests/          host tooling, verification scripts, unit tests
```

</details>

<br>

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

<br>

MIT License ([LICENSE](LICENSE)). Third-party code stays under its original licenses.

<br>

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
