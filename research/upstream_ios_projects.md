# Upstream iOS projects

These are upstream claims and observations from a documentation review. W0lfSword has no device validation for these projects.

| Project | What upstream documents | Relevance to W0lfSword |
|---|---|---|
| [hotd0g](https://github.com/lostfnm/hotd0g) | GPL-3.0 sandbox escape research. The README claims iOS 15.0 through 27.3 RC. | Track as a userspace security disclosure. Keep the release-candidate qualifier in any advisory record. |
| [blobswap](https://github.com/rooootdev/blobswap) | GPL-3.0 iOS app advertising a sandbox escape on 17.0–27.3. Upstream credits hotd0g. | Record the attribution. Its broader version claim needs independent evidence before it appears as verified coverage. |
| [lara](https://github.com/rooootdev/lara) | AGPL-3.0 DarkSword customization toolbox. Lists iOS 17.0–18.7.1 and 26.0–26.0.1, with A19 and M5 exclusions. Reports one A12 test on 16.7.2. | Use as a comparison for how the compatibility report distinguishes documented support from a single reported test. |
| [iOS27.0.1-SPTM-Research](https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research) | The README studies an SPTM patch on iPhone Air across iOS 27.2 beta 1 and beta 3. The compared versions differ from the repository name. | Use as a firmware inventory example. Record both exact builds, the device, and the evidence source when citing a comparison. |
| [GoldenNugget](https://github.com/GoldensHQ/GoldenNugget) | AGPL-3.0 desktop customization project advertising iOS 27 support. Coverage depends on the feature. | Use as a comparison for capability-specific reporting and preflight checks. The upstream iOS 27 headline alone does not establish support for a particular build and feature. |
| [worse_query](https://github.com/forcequitOS/worse_query) | GPL-3.0 sandbox escape for iOS 26.0–26.7.2 / 27.2: App Group `Library/Caches` symlink → containermanagerd sandbox extension. | Ported (`kexploit/worse_query_escape.{h,m}`, policy host test, tweak fallback, Hub app probe + App Group entitlement). See [revealer_projects.md](revealer_projects.md). |
| [airlift](https://github.com/0xjohnnydev/airlift) | MIT AirTraffic Books-sync sandbox escape for iOS 27.0 build 24A437 (tested iPhone19,2). | Ported host tooling (`scripts/airlift_poc.py`, `pocs/airlift/`, `airlift` CLI); device run is macOS-only. See [revealer_projects.md](revealer_projects.md). |
| [Lightshield](https://github.com/forcequitOS/Lightshield) | MIT WebKit JIT-disable tweak, iOS 15+ (Lockdown Mode-lite). | Ported as tweak template `lightshield` (CFPreferences instead of libSandy). See [revealer_projects.md](revealer_projects.md). |
| [Serotonin](https://github.com/SerotoninApp/Serotonin) | iOS 16 semi-jailbreak (kfd + launchd namecache patch + CoreTrust). | Reference port of the launchd namecache swap in `pocs/serotonin/`; not wired into the iOS 17–26 engine. See [revealer_projects.md](revealer_projects.md). |
| [authd_nday](https://github.com/hrtowii/authd_nday) | macOS authd rules-engine local root (CVE-2026-112430), macOS 26.5.1, patched in 27.2. | PoC kept in `pocs/authd_nday/`; CVE catalog row. macOS-only, not applicable to iOS. See [revealer_projects.md](revealer_projects.md). |

For project priorities, see [the roadmap](../ROADMAP.md#00--december-2026-refresh). Keep upstream claims separate from W0lfSword's own device and build verification. Detailed inspection notes and the device-validation record for the Revealer projects live in [revealer_projects.md](revealer_projects.md).
