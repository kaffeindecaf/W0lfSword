// launchd_namecache_swap.c — reference port of Serotonin's SwitchSysBin
// (SerotoninApp/Serotonin usprebooter/fun/vnode.m).
//
// REFERENCE ONLY — not part of the W0lfSword engine build. Serotonin targets
// iOS 16 (kfd); W0lfSword's kernel path starts at iOS 17.0 and already has
// vnode namecache walking in kexploit/vnode.m. The nc_vid (+0x40),
// nc_name (+0x60), vnode id (+0x74) and v_holdcount (+0xB4) offsets below are
// the ones Serotonin carries for iOS 16; only off_namecache_nc_vp (0x50) and
// off_namecache_nc_child_tqe_next (0x10) come from W0lfSword's offsets table.
// Verify per kernelcache before ever wiring this into a build.
//
// Upstream flow (fun/vnode.m SwitchSysBin):
//   walk /sbin's v_ncchildren list -> match cached name "launchd" ->
//   with_vnd = getVnodeAtPath(patched launchd)
//   with_vnd_id = kread64(with_vnd + 116)            // v_id
//   kwrite64(nc + 80, with_vnd)                      // nc_vp
//   kwrite32(nc + 64, with_vnd_id)                   // nc_vid
//   vnode_increment(with_vnd)                        // v_holdcount + 1

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "kexploit/krw.h"
#include "kexploit/offsets.h"
#include "kexploit/vnode.h"
#include "kexploit/xpaci.h"
#include "utils/tweak_log.h"

// iOS 16 Serotonin constants (not in W0lfSword's offsets.m).
#define SEROTONIN_OFF_NAMECACHE_NC_VID   0x40
#define SEROTONIN_OFF_NAMECACHE_NC_NAME  0x60
#define SEROTONIN_OFF_VNODE_V_ID         0x74
#define SEROTONIN_OFF_VNODE_HOLDCOUNT    0xB4

static bool namecache_name_matches(uint64_t nc, const char *want) {
    uint64_t nameptr = xpaci(kread64(nc + SEROTONIN_OFF_NAMECACHE_NC_NAME));
    if (!nameptr) return false;
    char name[256];
    memset(name, 0, sizeof(name));
    kreadbuf(nameptr, name, sizeof(name) - 1);
    return strcmp(name, want) == 0;
}

static void vnode_increment_holdcount(uint64_t vnode) {
    uint32_t holdcount = kread32(vnode + SEROTONIN_OFF_VNODE_HOLDCOUNT);
    kwrite32(vnode + SEROTONIN_OFF_VNODE_HOLDCOUNT, holdcount + 1);
}

// Redirect the directory vnode's cached child `what` to the file at `with_path`.
// Returns the directory vnode (0 on failure) and stores the original namecache
// entry fields in the out-params for a later restore.
uint64_t serotonin_switch_sys_bin(const char *dir_path, const char *what,
                                  const char *with_path,
                                  uint64_t *orig_nc, uint64_t *orig_nc_vp,
                                  uint32_t *orig_nc_vid) {
    uint64_t dir_vnode = get_vnode_for_path_by_chdir(dir_path);
    if (dir_vnode == (uint64_t)-1) return 0;

    uint64_t nc = xpaci(kread64(dir_vnode + off_vnode_v_ncchildren_tqh_first));
    int maxIter = 4096;
    while (nc && maxIter-- > 0) {
        uint64_t child_vnode = xpaci(kread64(nc + off_namecache_nc_vp));
        if (child_vnode && namecache_name_matches(nc, what)) {
            uint64_t replacement = get_vnode_for_path_by_open(with_path);
            if (replacement == (uint64_t)-1) return 0;
            uint32_t replacement_id = kread32(replacement + SEROTONIN_OFF_VNODE_V_ID);

            if (orig_nc) *orig_nc = nc;
            if (orig_nc_vp) *orig_nc_vp = kread64(nc + off_namecache_nc_vp);
            if (orig_nc_vid) *orig_nc_vid = kread32(nc + SEROTONIN_OFF_NAMECACHE_NC_VID);

            kwrite64(nc + off_namecache_nc_vp, replacement);
            kwrite32(nc + SEROTONIN_OFF_NAMECACHE_NC_VID, replacement_id);
            vnode_increment_holdcount(replacement);
            return dir_vnode;
        }
        nc = xpaci(kread64(nc + off_namecache_nc_child_tqe_next));
    }
    return 0;
}
