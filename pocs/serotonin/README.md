# Serotonin reference port — launchd namecache swap

Ported from [SerotoninApp/Serotonin](https://github.com/SerotoninApp/Serotonin)
(`usprebooter/fun/vnode.m`, `SwitchSysBin`/`SwitchSysBin160`, plus the
`RootHelperSample` launchd shim). Serotonin targets iOS 16 with kfd; W0lfSword's
kernel path starts at iOS 17.0 and already has vnode namecache walking
(`kexploit/vnode.m: vnode_get_child_vnode`), so this file is kept as a
documented reference implementation and is **not** linked into the engine.

## What upstream does

1. Find the `/sbin` directory vnode and walk its `v_ncchildren` namecache list.
2. For each entry, read the cached name (`nc_name` pointer) and compare it with
   `launchd`.
3. Overwrite the namecache entry's vnode pointer (`nc_vp`, offset 0x50 on the
   tested builds) and vnode id (`nc_vid`, offset 0x40) with those of a patched
   launchd binary, then bump the replacement vnode's `v_holdcnt`.
4. On iOS 16.0–16.3 (and 16.6b1) upstream uses a variant that swaps the
   `v_nclinks` pointer instead (`SwitchSysBin160`).

`pocs/serotonin/launchd_namecache_swap.c` carries the W0lfSword-API-shaped
port of step 1–3 for reference. The offsets 0x40/0x50/0x60 are the ones
Serotonin hardcodes for iOS 16; W0lfSword's `offsets.m` only carries
`off_namecache_nc_vp` (0x50) and `off_namecache_nc_child_tqe_next` (0x10),
which are used here, while `nc_vid`/`nc_name` are explicit iOS 16 constants
in the reference file. Verify against the target kernelcache before ever
wiring this into a build.

## Other Serotonin pieces inspected

- `RootHelperSample/entitlements.plist` — launchd shim entitlements
  (`platform-application`, persona-mgmt, xpc launchd userspace-reboot, etc.).
- `usprebooter/fun/cs_blobs.h` — CoreTrust/cs_blobs helpers (iOS 16 era).
- `usprebooter/troller.m` — userspace reboot via `com.apple.mmaintenanced`
  XPC `cmd 5`.
- `usprebooter/overwriter.m` — launchd replacement selector by iOS version.
