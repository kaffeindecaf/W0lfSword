# W0lfSword

Filza tweak (`FilzaApplySandboxExt.dylib`), standalone test-harness app (`W0lfSword Hub`), and Linux/macOS host CLI for iOS kernel research.

On supported iOS builds it runs DarkSword (`CVE-2025-43520`) for kernel R/W, sandbox escape, and SSV writes inside Filza. On your computer, the same CLI handles offline XPF offset resolution, kernelcache diffing, panic triage, and CVE lookups without a phone plugged in.

Use a test device you own. The kernel stage can panic a phone; rebooting clears in-memory patches, while anything written to disk stays. W0lfSword needs your own copy of Filza and is not a jailbreak or recovery tool.

[Why W0lfSword](#why-use-w0lfsword) · [Quick start](#quick-start) · [Usage guide](#usage-guide) · [Device support](#device-support) · [How it works](#how-it-works) · [Building](#building-and-testing) · [Contributing](#contributing)

<br>

## Why use W0lfSword

Most iOS kernel research setups end up as a pile of one-off scripts, hardcoded offsets, and fragile SSH commands. W0lfSword puts the device code and the host tooling in one repo with repeatable checks.

- **Works without a phone attached.** Resolve kernelcache offsets with XPF, query `blacktop/ipsw-diffs` build deltas, check offset drift, classify `.ips` panic logs, and browse CVE/attack-chain catalogs straight from Linux or macOS.
- **Builds iOS tweaks and IPAs on Linux.** Cross-compiles the tweak `.deb`, the shared static engine (`libw0lfengine.a`), and the standalone W0lfSword Hub `.ipa` via Theos and vendored `ldid`, with no Xcode or macOS required for builds.
- **One CLI from check to deploy.** Auto-discover a test device, check exact `ProductType@Build` support, build, deploy over SSH or USB, stream logs, and collect crash reports non-destructively.
- **Safety rails by default.** Includes `--safe` mode (UI hooks only, no kernel writes), staged `W0LF_TEST_MODE=1` progression (readonly -> write probe -> full chain), a 3-crash panic guard, and host-side C/Python test suites before anything touches hardware.

<br>

## Quick start

Clone the repository and open the interactive menu (or print the command index):

```bash
git clone https://github.com/kaffeindecaf/W0lfSword.git
cd W0lfSword
./W0lfSword            # interactive menu
./W0lfSword commands   # full command list with aliases
```

<br>

### Install build tools and check your setup

Run the setup helper once, then verify your local toolchain:

```bash
sudo ./W0lfSword setup   # Linux (installs Theos/dpkg/clang deps)
./W0lfSword setup        # macOS (run WITHOUT sudo for Homebrew)

./W0lfSword doctor       # verify toolchain
./W0lfSword doctor --json  # machine-readable toolchain + connected USB device report
```

Before deploying anything to a phone, check your exact model and iOS version:

```bash
./W0lfSword exploits iPhone14,7 26.0.1
```

<br>

## Usage guide

Run `./W0lfSword explain <command>` anytime for plain-English docs, flags, and caveats for any subcommand.

<br>

### 1. Jailbroken test device (Filza + OpenSSH)

Start in safe mode to verify packaging, SSH/USB transport, and UI hooks without touching kernel memory:

```bash
sudo ./W0lfSword adderall --safe          # Wi-Fi (auto-discovers device)
sudo ./W0lfSword adderall --safe --usb    # USB transport
```

Day-to-day commands once deployed:

```bash
./W0lfSword monitor          # stream /tmp/FilzaTweak.log live
./W0lfSword log 100          # fetch the last 100 log lines
./W0lfSword safe on          # toggle UI-hooks-only mode
./W0lfSword toggle on        # disable the tweak remotely without uninstalling
./W0lfSword reboot           # reboot device over SSH
```

<br>

### 2. Non-jailbroken device and W0lfSword Hub

For iOS 18.0-26.0.1 without a jailbreak, inspect the USB install flow first (requires your own Filza IPA):

```bash
./W0lfSword explain nojailbreak
./W0lfSword mha /path/to/Filza.ipa        # optional MobileHouseArrest re-sign build
```

If you want to test the shared engine without Filza, build the standalone **W0lfSword Hub** test-harness `.ipa` (includes boot offset checks, read-only kernel/cred probes, the L4 sandbox-escape test suite with per-probe timeouts, a safe-mode toggle, and JSON/text export):

```bash
make libengine
bash scripts/build_hub_ipa.sh trollstore 1.0 --release
```

See [pocs/hub_shell/README.md](pocs/hub_shell/README.md) for TrollStore vs. free-account sideload entitlements and current Hub scope.

<br>

### 3. Offline kernelcache and offset research (host only)

No device required:

```bash
./W0lfSword offsets                            # offset coverage across iOS versions
./W0lfSword kernelcache resolve kc.img4        # resolve offsets with host xpf-cli
./W0lfSword kernelcache diff kcA.img4 kcB.img4 # diff two kernelcaches
./W0lfSword diffs                              # query precomputed blacktop/ipsw-diffs deltas
./W0lfSword drift                              # flag offsets needing re-verification
./W0lfSword kcwatch                            # poll new releases for offset shifts
```

<br>

### 4. Panic collection and crash triage

Copy `panic-full` logs off an unlocked, trusted USB device without deleting the phone's copies, then classify them or export a redacted triage bundle:

```bash
./W0lfSword panic usb                                           # default: libimobiledevice (--keep --filter)
./W0lfSword panic usb --backend pymobiledevice3                 # optional read-only backend
./W0lfSword panic usb --bundle .w0lfsword/panics/triage.json    # import + redacted JSON bundle
./W0lfSword panic list                                          # list archived reports
./W0lfSword panic analyze .w0lfsword/panics/<file>.ips          # map panic signature to tracked CVEs
```

Repeat USB imports are deduplicated by SHA-256. Pass a UDID from `idevice_id -l` if more than one phone is connected.

For quick local text comparisons (plists, offset tables, logs), use:

```bash
bash scripts/file_diff.sh before.plist after.plist   # exits 0 identical, 1 different, 2 error
```

<br>

### 5. Post-escape modules and research catalog

```bash
./W0lfSword cve [filter]       # browse CVE catalog (kernel, userspace, sandbox, tcc, ssv, live)
./W0lfSword chains             # inspect tracked attack chains
./W0lfSword mobilegestalt      # dump/edit/backup MobileGestalt keys (USB/AFC or --ssh)
./W0lfSword sbtweak            # SpringBoard RemoteCall live tweak driver
./W0lfSword tweaks             # browse/build/install Logos tweak templates
./W0lfSword airlift            # AirLift Books-sync PoC (--make-only <dir> on any OS)
./W0lfSword bl_sbx             # bl_sbx host tool (itunesstored/bookassetd write-escape research)
./W0lfSword tcc                # TCC.db SQL tool and Target Flag helpers
```

Fuzzing harnesses, kernelcache writeups, and device-targeting PoCs (`poc`, `poclab`, `fuzz`) are documented in [research/README.md](research/README.md).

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

## How it works

When Filza opens, `FilzaApplySandboxExt.dylib` installs its UI hooks (live log overlay, plus padlock bypass on jailbroken builds) and starts the exploit runner.

DarkSword (`ICMPv6` socket spray + `IOSurface` physical OOB) sets up `kread`/`kwrite`. From there the tweak walks `proc -> ucred -> cr_label -> sandbox` to patch Filza's sandbox extensions (falling back to borrowing extensions from `cfprefsd`, `securityd`, `notifyd`, or `lsd`), then redirects vnode `v_data` pointers so Filza's normal browser can write through SSV.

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

## Building and testing

Needs Theos, `clang`, an iPhoneOS SDK, and `dpkg-deb`. Full Linux, macOS, and on-device build notes are in [BUILD.md](BUILD.md).

```bash
make package                                           # debug .deb
make package FINALPACKAGE=1 DEBUG=0                    # stripped release .deb (no KPRINTF)
make libengine                                         # shared static engine (libw0lfengine.a)
bash scripts/build_hub_ipa.sh trollstore 1.0 --release # standalone W0lfSword Hub IPA
```

<br>

### Host verification

All verification suites below run on the host without a phone:

```bash
./W0lfSword audit                         # static analysis, shellcheck, dead-fn scan, CLI consistency
python3 -m pytest -q tests/               # Python unit tests
bash scripts/regression.sh --skip-build   # compiled host C tests + policy checks (drop --skip-build to include Theos builds)
bash scripts/check_host_verification.sh   # full pinned host verification (--with-builds for cross-builds)
```

<br>

## Project layout

- [BUILD.md](BUILD.md) · [TESTING.md](TESTING.md) · [ROADMAP.md](ROADMAP.md)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) · [docs/KERNEL_PRIMITIVES_API.md](docs/KERNEL_PRIMITIVES_API.md) · [docs/GLOSSARY.md](docs/GLOSSARY.md)
- [docs/OFFSET_RESOLUTION_GUIDE.md](docs/OFFSET_RESOLUTION_GUIDE.md) · [docs/ADDING_NEW_DEVICE_VERSION.md](docs/ADDING_NEW_DEVICE_VERSION.md)
- [pocs/hub_shell/README.md](pocs/hub_shell/README.md) (standalone W0lfSword Hub app)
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
docs/                     threat model, offset guide, API reference, glossary
scripts/, tests/          host tooling, verification scripts, C & Python unit tests
```

</details>

<br>

## Contributing

Contributions are welcome, especially host tooling improvements, new offset blocks, unit tests, and W0lfSword Hub features.

<br>

### Good places to start

- Pick an open item from [ROADMAP.md](ROADMAP.md) (Section `0.0` for host tools, Section `L` for W0lfSword Hub).
- Add or verify offsets for a new iOS build following [docs/ADDING_NEW_DEVICE_VERSION.md](docs/ADDING_NEW_DEVICE_VERSION.md) and [docs/OFFSET_RESOLUTION_GUIDE.md](docs/OFFSET_RESOLUTION_GUIDE.md).
- Add host-side C or Python tests under `tests/` with a runner in `scripts/run_*_host_test.sh` wired into `scripts/regression.sh`.

<br>

### Conventions and PR checklist

1. **CLI wiring:** If you add or rename a command in `W0lfSword`, update the registry, dispatch case, menu/help text, and `explain_text`, then confirm `python3 scripts/cli_consistency.py` reports 0 findings.
2. **Roadmap stats:** If you check off or add items in `ROADMAP.md`, regenerate the summary table with `python3 scripts/roadmap_stats.py --write ROADMAP.md`.
3. **Host checks before pushing:**
   ```bash
   python3 -m pytest -q tests/
   bash scripts/regression.sh --skip-build
   ./W0lfSword audit
   ```
4. **Be explicit about verification:** Clearly state whether a change was verified on the host only or tested on real hardware (and name the exact `ProductType` and iOS build). Never commit guessed offsets or unverified hardware claims.
5. **Keep local artifacts out of git:** Device crash logs (`.w0lfsword/`), personal IPAs, and local bounty notes stay gitignored.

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
