//
//  mobilegestalt.m
//  W0lfSword - MobileGestalt editing module (Chain F kernel-route impl)
//
//  See mobilegestalt.h for the host protocol. Objective-C is used for plist
//  + JSON handling only; every filesystem op is raw POSIX (open/write/fsync/
//  rename/opendir/readdir/unlink) so the module is immune to the SSV
//  NSFileManager swizzles in Tweak.m and to Filza's own file layer. MRC (the
//  project builds without -fobjc-arc): no code below stores autoreleased
//  objects in statics.
//
//  Ops: respring, status, get, set, unset, batch, dump/export, restore,
//  reset, get-cachedata, set-cachedata, plus ls (raw POSIX dir listing) and
//  rm (whitelisted icon-cache delete for the white-icon recovery fix).
//  ls/rm gate on the same post-escape write check as set/unset.
//
//  Build note: substrate-free (plain Foundation), included in BOTH the MHA
//  and jailbroken tweak builds via the Makefile.
//

#import <Foundation/Foundation.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <sys/proc.h>
#import <signal.h>
#import <dirent.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <strings.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdint.h>
#import <stdlib.h>
#import <limits.h>
#import <dlfcn.h>
#import <mach-o/loader.h>
#import <mach-o/dyld.h>

#include "mobilegestalt.h"
#include "mg_catalog.h"
#include "../utils/tweak_log.h"

// iOS 18.x-era container name (pre-26 fallback) and the 26.x container that
// bl_sbx/SparseBoxPlus/Erosion all target. The module globs for whichever
// exists on the device.
#define MG_CONTAINER_26   "systemgroup.com.apple.mobilegestaltcache"
#define MG_CONTAINER_18   "systemgroup.com.apple.mobilegestalt"
#define MG_REL_PATH       "Library/Caches/com.apple.MobileGestalt.plist"
#define MG_CMD_PREFIX     "mg-cmd-"
#define MG_RESULT_PREFIX  "mg-result-"
#define MG_STATE_PREFIX   "mg-state-"

// ---------------------------------------------------------------------------
// Catalog helpers (pure-C table lives in mobilegestalt/mg_catalog.c, included
// above so the Theos build needs no Makefile change; host tests compile it
// directly).
// ---------------------------------------------------------------------------

static BOOL mg_entry_is_nested(const mg_catalog_entry *entry) {
    return entry && (entry->flags & MG_FLAG_NESTED_ARTWORK) && entry->subkey;
}

static const mg_catalog_entry *mg_entry_for_cmd(NSDictionary *cmd, const char **out_key) {
    id nameOrKey = cmd[@"name"] ?: cmd[@"key"];
    if (![nameOrKey isKindOfClass:[NSString class]] || [nameOrKey length] == 0) {
        if (out_key) *out_key = NULL;
        return NULL;
    }
    const char *nk = [nameOrKey UTF8String];
    const mg_catalog_entry *entry = mg_catalog_find(nk);
    const char *key = entry ? entry->key : (mg_catalog_is_valid_key(nk) ? nk : NULL);
    if (out_key) *out_key = key;
    return key ? entry : NULL;
}

// ---------------------------------------------------------------------------
// Path discovery
// ---------------------------------------------------------------------------

static char g_mg_path[PATH_MAX] = {0};

// The systemgroup container UUID is stable per device, but glob anyway so a
// future container rename doesn't break the module.
static const char *mg_find_plist_path(void) {
    if (g_mg_path[0]) return g_mg_path;

    NSString *sg = @"/var/containers/Shared/SystemGroup";
    NSArray *entries = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:sg error:NULL];
    // Prefer the 26.x container name (bl_sbx/SparseBoxPlus/Erosion target),
    // fall back to any *mobilegestalt* container (18.x-era name).
    NSArray *wanted = @[ @MG_CONTAINER_26, @"__any__" ];
    for (NSString *w in wanted) {
        for (NSString *dir in entries) {
            BOOL isDir = NO;
            if (![[NSFileManager defaultManager] fileExistsAtPath:
                  [sg stringByAppendingPathComponent:dir] isDirectory:&isDir] || !isDir) continue;
            if ([w isEqualToString:@"__any__"]) {
                if (![dir containsString:@"mobilegestalt"]) continue;
            } else if (![dir isEqualToString:w]) {
                continue;
            }
            NSString *cand = [[sg stringByAppendingPathComponent:dir]
                              stringByAppendingPathComponent:@MG_REL_PATH];
            if ([[NSFileManager defaultManager] fileExistsAtPath:cand]) {
                snprintf(g_mg_path, sizeof(g_mg_path), "%s", [cand UTF8String]);
                TweakLog("[MG] gestalt cache: %s", g_mg_path);
                return g_mg_path;
            }
        }
    }
    // One-time log: mg_poll_commands runs on the 0.5s HUD tick, so logging
    // per miss flooded the log + os_log + HUD ring 2x/sec on stock devices
    // (seen 2026-09-04: "gestalt cache NOT FOUND" every tick, repeating
    // output on the HUD panel).
    static int s_notFoundLogged = 0;
    if (!s_notFoundLogged) {
        s_notFoundLogged = 1;
        TweakLog("[MG] gestalt cache NOT FOUND under %s", [sg UTF8String]);
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// plist read/write (raw POSIX, atomic)
// ---------------------------------------------------------------------------

static NSString *mg_docs(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
}

static int mg_write_all_fd(int fd, const uint8_t *bytes, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, bytes + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int mg_read_raw_file(const char *path, uint8_t **out_buf, size_t *out_len,
                            char *errbuf, size_t errlen) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        snprintf(errbuf, errlen, "open %s failed errno=%d (%s)", path, errno, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        snprintf(errbuf, errlen, "fstat %s failed errno=%d (%s)", path, errno, strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        snprintf(errbuf, errlen, "%s is not a regular file", path);
        close(fd);
        return -1;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (64u * 1024u * 1024u)) {
        snprintf(errbuf, errlen, "%s has an implausible size", path);
        close(fd);
        return -1;
    }
    size_t len = (size_t)st.st_size;
    uint8_t *buf = malloc(len ? len : 1);
    if (!buf) {
        snprintf(errbuf, errlen, "out of memory reading %s", path);
        close(fd);
        return -1;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            snprintf(errbuf, errlen, "read %s failed errno=%d (%s)", path, errno, strerror(errno));
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != len) {
        snprintf(errbuf, errlen, "short read on %s", path);
        free(buf);
        return -1;
    }
    if (out_buf) *out_buf = buf; else free(buf);
    if (out_len) *out_len = len;
    return 0;
}

static void mg_fsync_parent_dir(const char *path) {
    char dir[PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s", path) >= (int)sizeof(dir)) return;
    char *slash = strrchr(dir, '/');
    if (!slash) return;
    if (slash == dir) slash[1] = '\0'; else *slash = '\0';
    int fd = open(dir, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        fsync(fd);
        close(fd);
    }
}

static int mg_atomic_replace_raw(const char *path, const uint8_t *bytes, size_t len,
                                 const struct stat *owner_hint, int have_owner,
                                 char *errbuf, size_t errlen) {
    char dir[PATH_MAX];
    if (snprintf(dir, sizeof(dir), "%s", path) >= (int)sizeof(dir)) {
        snprintf(errbuf, errlen, "path too long");
        return -1;
    }
    char *slash = strrchr(dir, '/');
    if (!slash) {
        snprintf(errbuf, errlen, "path has no directory component");
        return -1;
    }
    if (slash == dir) slash[1] = '\0'; else *slash = '\0';

    char tmp[PATH_MAX];
    int n = snprintf(tmp, sizeof(tmp), "%s/%s", dir, ".mg-tmp-XXXXXX");
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        snprintf(errbuf, errlen, "temp path too long");
        return -1;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        snprintf(errbuf, errlen, "mkstemp in %s failed errno=%d (%s)", dir, errno, strerror(errno));
        return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);

    mode_t mode = 0644;
    if (have_owner && owner_hint) {
        mode = owner_hint->st_mode & 07777;
        if (owner_hint->st_uid != geteuid() || owner_hint->st_gid != getegid()) {
            if (fchown(fd, owner_hint->st_uid, owner_hint->st_gid) != 0) {
                snprintf(errbuf, errlen, "fchown %d:%d failed errno=%d (%s)",
                         (int)owner_hint->st_uid, (int)owner_hint->st_gid, errno, strerror(errno));
                close(fd);
                unlink(tmp);
                return -1;
            }
        }
    }
    if (fchmod(fd, mode) != 0) {
        snprintf(errbuf, errlen, "fchmod failed errno=%d (%s)", errno, strerror(errno));
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (mg_write_all_fd(fd, bytes, len) != 0) {
        snprintf(errbuf, errlen, "write failed errno=%d (%s)", errno, strerror(errno));
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (fsync(fd) != 0) {
        snprintf(errbuf, errlen, "fsync failed errno=%d (%s)", errno, strerror(errno));
        close(fd);
        unlink(tmp);
        return -1;
    }
    if (close(fd) != 0) {
        snprintf(errbuf, errlen, "close failed errno=%d (%s)", errno, strerror(errno));
        unlink(tmp);
        return -1;
    }

    uint8_t *tmp_bytes = NULL;
    size_t tmp_len = 0;
    if (mg_read_raw_file(tmp, &tmp_bytes, &tmp_len, errbuf, errlen) != 0) {
        unlink(tmp);
        return -1;
    }
    int tmp_ok = (tmp_len == len && (len == 0 || memcmp(tmp_bytes, bytes, len) == 0));
    free(tmp_bytes);
    if (!tmp_ok) {
        snprintf(errbuf, errlen, "temp read-back verify FAILED");
        unlink(tmp);
        return -1;
    }

    if (rename(tmp, path) != 0) {
        snprintf(errbuf, errlen, "rename failed errno=%d (%s)", errno, strerror(errno));
        unlink(tmp);
        return -1;
    }
    mg_fsync_parent_dir(path);

    uint8_t *verify = NULL;
    size_t verify_len = 0;
    if (mg_read_raw_file(path, &verify, &verify_len, errbuf, errlen) != 0) {
        return -1;
    }
    int ok = (verify_len == len && (len == 0 || memcmp(verify, bytes, len) == 0));
    free(verify);
    if (!ok) {
        snprintf(errbuf, errlen, "read-back verify FAILED");
        return -1;
    }
    return 0;
}

static int mg_write_bytes_atomic(const char *path, const uint8_t *bytes, size_t len,
                                 char *errbuf, size_t errlen) {
    struct stat st;
    int have_orig = 0;
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            snprintf(errbuf, errlen, "target %s is not a regular file", path);
            return -1;
        }
        have_orig = 1;
    } else if (errno != ENOENT) {
        snprintf(errbuf, errlen, "lstat %s failed errno=%d (%s)", path, errno, strerror(errno));
        return -1;
    }

    uint8_t *orig = NULL;
    size_t orig_len = 0;
    if (have_orig) {
        if (mg_read_raw_file(path, &orig, &orig_len, errbuf, errlen) != 0) return -1;
    }

    int rc = mg_atomic_replace_raw(path, bytes, len, have_orig ? &st : NULL, have_orig,
                                   errbuf, errlen);
    if (rc != 0 && have_orig) {
        uint8_t *cur = NULL;
        size_t cur_len = 0;
        char eb2[256];
        int same = 0;
        if (mg_read_raw_file(path, &cur, &cur_len, eb2, sizeof(eb2)) == 0) {
            same = (cur_len == orig_len && (cur_len == 0 || memcmp(cur, orig, cur_len) == 0));
            free(cur);
        }
        if (!same) {
            char rb[256];
            if (mg_atomic_replace_raw(path, orig, orig_len, &st, 1, rb, sizeof(rb)) == 0) {
                TweakLog("[MG] rollback restored original after write/verify failure");
            } else {
                TweakLog("[MG] rollback FAILED: %s", rb);
            }
        }
    }
    free(orig);
    return rc;
}

static int mg_backup_dir_path(char *out, size_t outlen) {
    NSString *docs = mg_docs();
    if (!docs) return -1;
    int n = snprintf(out, outlen, "%s/gestalt-backups", [docs UTF8String]);
    if (n < 0 || (size_t)n >= outlen) return -1;
    return 0;
}

static int mg_save_original_once(const char *orig, const uint8_t *raw, size_t len,
                                 char *errbuf, size_t errlen) {
    struct stat ost;
    if (lstat(orig, &ost) == 0) {
        if (!S_ISREG(ost.st_mode)) {
            snprintf(errbuf, errlen, "original backup path is not a regular file");
            return -1;
        }
        return 0;
    }
    if (errno != ENOENT) {
        snprintf(errbuf, errlen, "lstat original backup failed errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    int fd = open(orig, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        if (errno == EEXIST) return 0;
        snprintf(errbuf, errlen, "create original backup failed errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    if (fchmod(fd, 0644) != 0 || mg_write_all_fd(fd, raw, len) != 0 || fsync(fd) != 0) {
        snprintf(errbuf, errlen, "write original backup failed errno=%d (%s)", errno, strerror(errno));
        close(fd);
        unlink(orig);
        return -1;
    }
    close(fd);
    mg_fsync_parent_dir(orig);

    uint8_t *verify = NULL;
    size_t verify_len = 0;
    if (mg_read_raw_file(orig, &verify, &verify_len, errbuf, errlen) != 0) return -1;
    int ok = (verify_len == len && (len == 0 || memcmp(verify, raw, len) == 0));
    free(verify);
    if (!ok) {
        snprintf(errbuf, errlen, "original backup read-back verify FAILED");
        return -1;
    }
    return 0;
}

static int mg_save_backups(const char *path, char *errbuf, size_t errlen) {
    uint8_t *raw = NULL;
    size_t len = 0;
    if (mg_read_raw_file(path, &raw, &len, errbuf, errlen) != 0) return -1;

    char bdir[PATH_MAX];
    if (mg_backup_dir_path(bdir, sizeof(bdir)) != 0) {
        free(raw);
        snprintf(errbuf, errlen, "backup dir path too long");
        return -1;
    }
    if (mkdir(bdir, 0755) != 0 && errno != EEXIST) {
        snprintf(errbuf, errlen, "mkdir backup dir failed errno=%d (%s)", errno, strerror(errno));
        free(raw);
        return -1;
    }
    struct stat bst;
    if (lstat(bdir, &bst) != 0 || !S_ISDIR(bst.st_mode)) {
        snprintf(errbuf, errlen, "backup path is not a directory");
        free(raw);
        return -1;
    }

    char orig[PATH_MAX];
    int n = snprintf(orig, sizeof(orig), "%s/OriginalMobileGestalt.plist", bdir);
    if (n < 0 || (size_t)n >= sizeof(orig)) {
        snprintf(errbuf, errlen, "original backup path too long");
        free(raw);
        return -1;
    }
    if (mg_save_original_once(orig, raw, len, errbuf, errlen) != 0) {
        free(raw);
        return -1;
    }

    char rolling[PATH_MAX];
    n = snprintf(rolling, sizeof(rolling), "%s/com.apple.MobileGestalt.plist", bdir);
    if (n < 0 || (size_t)n >= sizeof(rolling)) {
        snprintf(errbuf, errlen, "rolling backup path too long");
        free(raw);
        return -1;
    }
    if (mg_write_bytes_atomic(rolling, raw, len, errbuf, errlen) != 0) {
        free(raw);
        return -1;
    }
    free(raw);
    return 0;
}

static NSMutableDictionary *mg_read_dict(const char *path, char *errbuf, size_t errlen) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (mg_read_raw_file(path, &buf, &len, errbuf, errlen) != 0) return nil;
    NSData *data = [NSData dataWithBytes:buf length:len];
    free(buf);
    if (!data) {
        snprintf(errbuf, errlen, "read allocation failed");
        return nil;
    }
    NSError *err = nil;
    id obj = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListMutableContainersAndLeaves format:NULL error:&err];
    if (!obj) {
        snprintf(errbuf, errlen, "plist parse failed: %s",
                 err ? [[err localizedDescription] UTF8String] : "unknown");
        return nil;
    }
    if (![obj isKindOfClass:[NSDictionary class]]) {
        snprintf(errbuf, errlen, "plist root is not a dictionary");
        return nil;
    }
    return (NSMutableDictionary *)obj;
}

static int mg_write_dict(const char *path, NSDictionary *dict, char *errbuf, size_t errlen) {
    BOOL binary = YES;
    uint8_t *raw = NULL;
    size_t raw_len = 0;
    char eb[128];
    if (mg_read_raw_file(path, &raw, &raw_len, eb, sizeof(eb)) == 0) {
        if (raw_len >= 8 && memcmp(raw, "bplist00", 8) != 0) binary = NO;
        free(raw);
    }

    NSPropertyListFormat fmt = binary ? NSPropertyListBinaryFormat_v1_0 : NSPropertyListXMLFormat_v1_0;
    NSError *err = nil;
    NSData *out = [NSPropertyListSerialization dataWithPropertyList:dict format:fmt options:0 error:&err];
    if (!out) {
        snprintf(errbuf, errlen, "serialize failed: %s",
                 err ? [[err localizedDescription] UTF8String] : "unknown");
        return -1;
    }
    return mg_write_bytes_atomic(path, (const uint8_t *)out.bytes, out.length, errbuf, errlen);
}

static NSString *mg_sysctl_string(const char *name) {
    char buf[256];
    size_t len = sizeof(buf);
    if (sysctlbyname(name, buf, &len, NULL, 0) != 0 || len == 0) return nil;
    if (len >= sizeof(buf)) len = sizeof(buf) - 1;
    buf[len] = '\0';
    if (buf[0] == '\0') return nil;
    return [NSString stringWithUTF8String:buf];
}

static NSString *mg_device_build_version(void) {
    NSString *v = mg_sysctl_string("kern.osversion");
    if (v) return v;
    NSData *d = [NSData dataWithContentsOfFile:@"/System/Library/CoreServices/SystemVersion.plist"];
    if (d) {
        id obj = [NSPropertyListSerialization propertyListWithData:d options:0 format:NULL error:NULL];
        if ([obj isKindOfClass:[NSDictionary class]]) {
            id b = [(NSDictionary *)obj objectForKey:@"ProductBuildVersion"];
            if ([b isKindOfClass:[NSString class]]) return (NSString *)b;
        }
    }
    return nil;
}

static NSString *mg_device_product_type(void) {
    NSString *v = mg_sysctl_string("hw.machine");
    if (v) return v;
    return mg_sysctl_string("hw.model");
}

static int mg_validate_plist_for_device(NSDictionary *dict, char *errbuf, size_t errlen) {
    NSString *devBuild = mg_device_build_version();
    NSString *devProduct = mg_device_product_type();
    id cv = dict[@"CacheVersion"];
    id extra = dict[@"CacheExtra"];
    id thin = [extra isKindOfClass:[NSDictionary class]]
        ? [(NSDictionary *)extra objectForKey:@"0+nc/Udy4WNG8S+Q7a/s1A"] : nil;
    const char *cv_s = [cv isKindOfClass:[NSString class]] ? [cv UTF8String] : NULL;
    const char *thin_s = [thin isKindOfClass:[NSString class]] ? [thin UTF8String] : NULL;
    mg_validate_info info;
    char veb[256];
    int rc = mg_validate_device_plist(devBuild ? [devBuild UTF8String] : NULL,
                                      devProduct ? [devProduct UTF8String] : NULL,
                                      cv_s, thin_s, &info, veb, sizeof(veb));
    if (rc != 0) {
        snprintf(errbuf, errlen, "device validation refused plist: %s", veb);
        TweakLog("[MG] REFUSING write: %s", veb);
        return -1;
    }
    if (!info.checked_build) TweakLog("[MG] device BuildVersion unavailable - CacheVersion check skipped");
    if (!info.checked_product) TweakLog("[MG] device ProductType unavailable - ThinningProductType check skipped");
    return 0;
}

typedef struct {
    const uint8_t *addr;
    size_t size;
    int is_auth;
} mg_macho_const_section;

static int mg_macho_name_eq(const char field[16], const char *want) {
    size_t n = strlen(want);
    if (n > 16) return 0;
    if (strncmp(field, want, 16) != 0) return 0;
    return n == 16 || field[n] == '\0';
}

static int mg_find_cachedata_offset_runtime(const char *key, size_t cachedata_len,
                                            size_t *out_offset, char *errbuf, size_t errlen) {
    if (!key || !*key) {
        snprintf(errbuf, errlen, "empty gestalt key");
        return -1;
    }
    if (cachedata_len == 0 || cachedata_len > MG_CACHEDATA_MAX_SIZE) {
        snprintf(errbuf, errlen, "CacheData length %zu is implausible", cachedata_len);
        return -1;
    }

    const char *libpath = "/usr/lib/libMobileGestalt.dylib";
    void *h = dlopen(libpath, RTLD_LAZY | RTLD_LOCAL);
    if (!h) {
        TweakLog("[MG] dlopen(%s) failed: %s (trying dyld image list)", libpath, dlerror());
    }

    const struct mach_header_64 *header = NULL;
    uint32_t img_count = _dyld_image_count();
    uint32_t img_index = 0;
    int found_image = 0;
    size_t lib_suffix_len = strlen("/libMobileGestalt.dylib");
    for (uint32_t i = 0; i < img_count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        size_t nlen = strlen(name);
        if (strcmp(name, libpath) == 0 ||
            (nlen >= lib_suffix_len &&
             strcmp(name + nlen - lib_suffix_len, "/libMobileGestalt.dylib") == 0)) {
            header = (const struct mach_header_64 *)_dyld_get_image_header(i);
            img_index = i;
            found_image = 1;
            break;
        }
    }
    if (!header) {
        snprintf(errbuf, errlen, "libMobileGestalt.dylib image not found");
        return -1;
    }
    if (header->magic != MH_MAGIC_64) {
        snprintf(errbuf, errlen, "libMobileGestalt.dylib is not a 64-bit Mach-O image");
        return -1;
    }
    if (header->ncmds == 0 || header->ncmds > 4096 ||
        header->sizeofcmds == 0 || header->sizeofcmds > (4u * 1024u * 1024u)) {
        snprintf(errbuf, errlen, "libMobileGestalt.dylib load commands are implausible");
        return -1;
    }

    intptr_t slide = found_image ? _dyld_get_image_vmaddr_slide(img_index) : 0;

    const uint8_t *base = (const uint8_t *)header;
    size_t cmd_off = sizeof(struct mach_header_64);
    size_t cmd_end = cmd_off + (size_t)header->sizeofcmds;
    if (cmd_end < cmd_off) {
        snprintf(errbuf, errlen, "load command range overflow");
        return -1;
    }

    const uint8_t *cstring = NULL;
    size_t cstring_size = 0;
    mg_macho_const_section consts[8];
    int nconst = 0;

    while (cmd_off < cmd_end) {
        if (cmd_end - cmd_off < sizeof(struct load_command)) {
            snprintf(errbuf, errlen, "truncated Mach-O load command");
            return -1;
        }
        const struct load_command *lc = (const struct load_command *)(base + cmd_off);
        if (lc->cmdsize < sizeof(struct load_command) || lc->cmdsize > cmd_end - cmd_off) {
            snprintf(errbuf, errlen, "invalid Mach-O load command size");
            return -1;
        }
        if (lc->cmd == LC_SEGMENT_64) {
            if (lc->cmdsize < sizeof(struct segment_command_64)) {
                snprintf(errbuf, errlen, "truncated LC_SEGMENT_64");
                return -1;
            }
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            size_t max_sects = (lc->cmdsize - sizeof(struct segment_command_64)) / sizeof(struct section_64);
            if (seg->nsects > max_sects) {
                snprintf(errbuf, errlen, "segment section count exceeds command size");
                return -1;
            }
            const struct section_64 *sects = (const struct section_64 *)((const uint8_t *)seg + sizeof(struct segment_command_64));
            for (uint32_t si = 0; si < seg->nsects; si++) {
                const struct section_64 *sec = &sects[si];
                uintptr_t addr = (uintptr_t)sec->addr + (uintptr_t)slide;
                size_t ssize = (size_t)sec->size;
                if (ssize > (256u * 1024u * 1024u)) {
                    snprintf(errbuf, errlen, "Mach-O section size implausible");
                    return -1;
                }
                if (mg_macho_name_eq(sec->segname, "__TEXT") &&
                    mg_macho_name_eq(sec->sectname, "__cstring")) {
                    if (!cstring) {
                        cstring = (const uint8_t *)addr;
                        cstring_size = ssize;
                    }
                } else if (mg_macho_name_eq(sec->sectname, "__const") &&
                           (mg_macho_name_eq(sec->segname, "__AUTH_CONST") ||
                            mg_macho_name_eq(sec->segname, "__DATA_CONST"))) {
                    if (nconst < 8) {
                        consts[nconst].addr = (const uint8_t *)addr;
                        consts[nconst].size = ssize;
                        consts[nconst].is_auth = mg_macho_name_eq(sec->segname, "__AUTH_CONST");
                        nconst++;
                    }
                }
            }
        }
        cmd_off += lc->cmdsize;
    }

    if (!cstring || cstring_size == 0) {
        snprintf(errbuf, errlen, "libMobileGestalt.dylib __TEXT/__cstring not found");
        return -1;
    }
    if (nconst == 0) {
        snprintf(errbuf, errlen, "libMobileGestalt.dylib __AUTH_CONST/__DATA_CONST __const not found");
        return -1;
    }

    size_t keylen = strlen(key);
    const uint8_t *key_addr = NULL;
    size_t pos = 0;
    while (pos < cstring_size) {
        const uint8_t *nul = memchr(cstring + pos, 0, cstring_size - pos);
        if (!nul) break;
        size_t slen = (size_t)(nul - (cstring + pos));
        if (slen == keylen && memcmp(cstring + pos, key, keylen) == 0) {
            key_addr = cstring + pos;
            break;
        }
        pos += slen + 1;
    }
    if (!key_addr) {
        snprintf(errbuf, errlen, "key string not found in libMobileGestalt __TEXT/__cstring");
        return -1;
    }

    int pointer_matches = 0;
    int plausible = 0;
    size_t found_offset = 0;
    for (int ci = 0; ci < nconst; ci++) {
        if (!consts[ci].addr || consts[ci].size < 8) continue;
        size_t slots = consts[ci].size / 8;
        for (size_t si = 0; si < slots; si++) {
            size_t slot_off = si * 8;
            uint64_t stored = 0;
            memcpy(&stored, consts[ci].addr + slot_off, 8);
            if (!mg_pointer_matches(stored, (uintptr_t)key_addr)) continue;
            pointer_matches++;
            size_t off = 0;
            uint16_t idx = 0;
            if (mg_cachedata_resolve_offset(consts[ci].addr, consts[ci].size,
                                            slot_off, cachedata_len, &off, &idx) != 0) {
                continue;
            }
            if (plausible == 0) {
                found_offset = off;
                plausible = 1;
            } else if (off != found_offset) {
                snprintf(errbuf, errlen,
                         "ambiguous CacheData offset: const references resolve to %zu and %zu (fail-closed)",
                         found_offset, off);
                return -1;
            }
        }
    }
    if (pointer_matches == 0) {
        snprintf(errbuf, errlen, "no __const pointer reference to key string found");
        return -1;
    }
    if (plausible == 0) {
        snprintf(errbuf, errlen, "CacheData offset from const struct is implausible (bounds/alignment) - refusing");
        return -1;
    }
    if (out_offset) *out_offset = found_offset;
    return 0;
}

// ---------------------------------------------------------------------------
// Respring (backboardd kill). Only meaningful with root creds.
// ---------------------------------------------------------------------------

static int mg_kill_process_by_name(const char *name, int sig) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0) return -1;
    struct kinfo_proc *procs = malloc(len);
    if (!procs) return -1;
    if (sysctl(mib, 4, procs, &len, NULL, 0) != 0) { free(procs); return -1; }
    size_t count = len / sizeof(struct kinfo_proc);
    int killed = 0;
    for (size_t i = 0; i < count; i++) {
        if (procs[i].kp_proc.p_comm[0] == '\0') continue;
        if (strncmp(procs[i].kp_proc.p_comm, name, MAXCOMLEN) == 0) {
            kill(procs[i].kp_proc.p_pid, sig);
            killed++;
        }
    }
    free(procs);
    return killed;
}

static int mg_respring(char *errbuf, size_t errlen) {
    int n = mg_kill_process_by_name("backboardd", SIGKILL);
    if (n <= 0) {
        snprintf(errbuf, errlen, "backboardd not found (killed=%d) - respring skipped", n);
        return -1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// JSON <-> plist value conversion
// ---------------------------------------------------------------------------

// CacheExtra entries can be Data (e.g. some region/device blobs). JSON
// cannot carry NSData, so export it as {"$b64": "..."} and accept the same
// shape back in.
static id mg_jsonify(id obj) {
    if (!obj) return [NSNull null];
    if ([obj isKindOfClass:[NSData class]]) {
        NSString *b64 = [(NSData *)obj base64EncodedStringWithOptions:0];
        return @{ @"$b64": b64 };
    }
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        for (id k in [(NSDictionary *)obj allKeys]) {
            out[k] = mg_jsonify([(NSDictionary *)obj objectForKey:k]);
        }
        return out;
    }
    if ([obj isKindOfClass:[NSArray class]]) {
        NSMutableArray *out = [NSMutableArray array];
        for (id item in (NSArray *)obj) [out addObject:mg_jsonify(item)];
        return out;
    }
    return obj;  // NSString / NSNumber / NSNull
}

static id mg_value_from_json(id val, char type) {
    if (!val || [val isKindOfClass:[NSNull class]]) return nil;
    if ([val isKindOfClass:[NSDictionary class]] && val[@"$b64"]) {
        NSData *d = [[NSData alloc] initWithBase64EncodedString:val[@"$b64"] options:0];
        return [d autorelease];
    }
    switch (type) {
        case MG_TYPE_INT:
            if ([val isKindOfClass:[NSNumber class]] || [val isKindOfClass:[NSString class]])
                return [NSNumber numberWithLongLong:[val longLongValue]];
            return nil;
        case MG_TYPE_BOOL:
            if ([val isKindOfClass:[NSNumber class]] || [val isKindOfClass:[NSString class]])
                return [NSNumber numberWithBool:[val boolValue]];
            return nil;
        case MG_TYPE_STRING:
            if ([val isKindOfClass:[NSString class]]) return val;
            if ([val isKindOfClass:[NSNumber class]]) return [val stringValue];
            return nil;
        case MG_TYPE_ARRAY: {
            if (![val isKindOfClass:[NSArray class]]) return nil;
            NSMutableArray *arr = [NSMutableArray array];
            for (id item in (NSArray *)val) {
                if ([item isKindOfClass:[NSNumber class]] || [item isKindOfClass:[NSString class]])
                    [arr addObject:[NSNumber numberWithLongLong:[item longLongValue]]];
                else
                    return nil;
            }
            return arr;
        }
        case MG_TYPE_DATA:
            if ([val isKindOfClass:[NSData class]]) return val;
            if ([val isKindOfClass:[NSString class]]) {
                NSData *d = [[NSData alloc] initWithBase64EncodedString:val options:0];
                return [d autorelease];
            }
            return nil;
        default:
            return val;
    }
}

// ---------------------------------------------------------------------------
// Command execution
// ---------------------------------------------------------------------------

static void mg_add_warning(NSMutableArray *warnings, const char *msg) {
    if (!warnings || !msg) return;
    NSString *s = [NSString stringWithUTF8String:msg];
    if (!s) return;
    for (NSString *w in warnings) {
        if ([w isEqualToString:s]) return;
    }
    [warnings addObject:s];
    TweakLog("[MG] WARN: %s", msg);
}

static void mg_add_entry_warnings(NSMutableArray *warnings, const mg_catalog_entry *entry) {
    if (!warnings || !entry) return;
    const char *w = mg_catalog_warning_for(entry);
    if (w) mg_add_warning(warnings, w);
    if (entry->flags & MG_FLAG_CACHE_DATA) {
        mg_add_warning(warnings, "NOTE: CacheData-backed key; use set-cachedata/get-cachedata to edit or read the CacheData blob.");
    }
}

static void mg_add_global_write_warnings(NSMutableArray *warnings) {
    mg_add_warning(warnings, "Reset other tools' MobileGestalt tweaks first; revert tweaks before uninstalling this tool to avoid needing a reset.");
    mg_add_warning(warnings, "Reboot or respring to apply MobileGestalt changes.");
}

static void mg_attach_warnings(NSMutableDictionary *res, NSMutableArray *warnings) {
    if (warnings && warnings.count > 0) res[@"warnings"] = warnings;
}

static int mg_op_set(NSMutableDictionary *extra, NSDictionary *cmd, char *errbuf, size_t errlen) {
    NSString *nameOrKey = cmd[@"name"] ?: cmd[@"key"];
    if (![nameOrKey isKindOfClass:[NSString class]] || nameOrKey.length == 0) {
        snprintf(errbuf, errlen, "set needs name or key");
        return -1;
    }
    const char *nk = [nameOrKey UTF8String];
    const char *key = NULL;
    const mg_catalog_entry *entry = mg_entry_for_cmd(cmd, &key);
    if (!key) {
        snprintf(errbuf, errlen, "invalid gestalt key '%s'", nk);
        return -1;
    }
    if (!entry) {
        TweakLog("[MG] raw key not in catalog: %s", nk);
    }

    id val = cmd[@"value"];
    if (!val || [val isKindOfClass:[NSNull class]]) {
        snprintf(errbuf, errlen, "set needs a value");
        return -1;
    }

    char type = MG_TYPE_NONE;
    BOOL explicit_type = NO;
    id tval = cmd[@"type"];
    if ([tval isKindOfClass:[NSString class]]) {
        const char *ts = [tval UTF8String];
        if (ts && *ts) {
            if (strcasecmp(ts, "json") == 0 || strcasecmp(ts, "auto") == 0) {
                type = MG_TYPE_NONE;
                explicit_type = YES;
            } else {
                type = mg_normalize_type(ts);
                if (!type) {
                    snprintf(errbuf, errlen, "unknown type '%s' (use int/string/bool/data/array/json)", ts);
                    return -1;
                }
                explicit_type = YES;
            }
        }
    }
    if (!explicit_type) type = entry ? entry->type : MG_TYPE_NONE;

    id obj = mg_value_from_json(val, type);
    if (!obj) {
        snprintf(errbuf, errlen, "unusable value for %s", nk);
        return -1;
    }

    if (mg_entry_is_nested(entry)) {
        id artObj = [extra objectForKey:@(key)];
        NSMutableDictionary *art = nil;
        if ([artObj isKindOfClass:[NSMutableDictionary class]]) {
            art = (NSMutableDictionary *)artObj;
        } else if ([artObj isKindOfClass:[NSDictionary class]]) {
            art = [NSMutableDictionary dictionaryWithDictionary:(NSDictionary *)artObj];
            [extra setObject:art forKey:@(key)];
        } else {
            art = [NSMutableDictionary dictionary];
            [extra setObject:art forKey:@(key)];
        }
        [art setObject:obj forKey:@(entry->subkey)];
    } else {
        [extra setObject:obj forKey:@(key)];
    }
    return 0;
}

static int mg_op_unset(NSMutableDictionary *extra, NSDictionary *cmd, char *errbuf, size_t errlen) {
    NSString *nameOrKey = cmd[@"name"] ?: cmd[@"key"];
    if (![nameOrKey isKindOfClass:[NSString class]] || nameOrKey.length == 0) {
        snprintf(errbuf, errlen, "unset needs name or key");
        return -1;
    }
    const char *nk = [nameOrKey UTF8String];
    const char *key = NULL;
    const mg_catalog_entry *entry = mg_entry_for_cmd(cmd, &key);
    if (!key) {
        snprintf(errbuf, errlen, "invalid gestalt key '%s'", nk);
        return -1;
    }
    if (mg_entry_is_nested(entry)) {
        id artObj = [extra objectForKey:@(key)];
        if ([artObj isKindOfClass:[NSMutableDictionary class]]) {
            NSMutableDictionary *art = (NSMutableDictionary *)artObj;
            [art removeObjectForKey:@(entry->subkey)];
            if (art.count == 0) [extra removeObjectForKey:@(key)];
        } else if ([artObj isKindOfClass:[NSDictionary class]]) {
            NSMutableDictionary *art = [NSMutableDictionary dictionaryWithDictionary:(NSDictionary *)artObj];
            [art removeObjectForKey:@(entry->subkey)];
            if (art.count == 0) [extra removeObjectForKey:@(key)];
            else [extra setObject:art forKey:@(key)];
        }
    } else {
        [extra removeObjectForKey:@(key)];
    }
    return 0;
}

// ---------------------------------------------------------------------------
// ls / rm raw POSIX helpers (white-icon recovery)
// ---------------------------------------------------------------------------

// The module's write gate: the process must actually be able to write the
// gestalt cache (post-escape). mg_poll_commands() does the same access()
// probe before dispatching; ls/rm re-check here so the direct
// mg_apply_command_json() API can't list/delete before the escape.
static BOOL mg_can_write(const char *path) {
    return geteuid() == 0 || access(path, W_OK) == 0;
}

// List a directory with raw opendir/readdir + stat (never NSFileManager, so
// the SSV swizzles can't fake results). Returns an array of {name,type,size}
// dicts sorted by name, or nil on error (errno detail in errbuf). *truncated
// is set when enumeration stopped at the 800-entry cap.
static NSArray *mg_list_dir(const char *dirpath, int *truncated, char *errbuf, size_t errlen) {
    *truncated = 0;
    DIR *d = opendir(dirpath);
    if (!d) {
        snprintf(errbuf, errlen, "opendir failed errno=%d (%s)", errno, strerror(errno));
        return nil;
    }

    // Strip trailing slashes (except root) so child paths are "dir/name".
    char base[PATH_MAX];
    snprintf(base, sizeof(base), "%s", dirpath);
    size_t blen = strlen(base);
    while (blen > 1 && base[blen - 1] == '/') base[--blen] = '\0';

    NSMutableArray *entries = [NSMutableArray array];
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", base, de->d_name);
        const char *type = "other";
        long long size = 0;
        struct stat st;
        if (stat(child, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                type = "dir";
            } else if (S_ISREG(st.st_mode)) {
                type = "file";
                size = (long long)st.st_size;
            }
        }
        if (entries.count >= 800) {
            *truncated = 1;
            break;
        }
        NSMutableDictionary *e = [NSMutableDictionary dictionary];
        NSString *fname = [NSString stringWithUTF8String:de->d_name];
        e[@"name"] = fname ? fname : (NSString *)@"<non-utf8>";   // never insert nil (raises)
        e[@"type"] = [NSString stringWithUTF8String:type];
        e[@"size"] = @(size);
        [entries addObject:e];
    }
    closedir(d);

    return [entries sortedArrayUsingComparator:^NSComparisonResult(id a, id b) {
        return [(NSString *)a[@"name"] compare:(NSString *)b[@"name"]];
    }];
}

// Icon-art cache whitelist for rm. ONLY these two locations (or subpaths) may
// be deleted - clearing the ART cache makes springboard re-render icons from
// bundles, fixing white icons after a SpringBoard crash. NEVER the icon
// LAYOUT plist /var/mobile/Library/SpringBoard/IconState.plist (iOS resets
// that via "Reset Home Screen Layout").
static const char *mg_rm_whitelist[] = {
    "/var/mobile/Library/Caches/com.apple.IconServices",
    "/var/mobile/Library/Caches/com.apple.springboard",
    NULL
};

static BOOL mg_rm_path_allowed(const char *inpath) {
    if (!inpath || !*inpath) return NO;

    // Normalize trailing slashes: "dir///" == "dir".
    char norm[PATH_MAX];
    snprintf(norm, sizeof(norm), "%s", inpath);
    size_t len = strlen(norm);
    while (len > 1 && norm[len - 1] == '/') norm[--len] = '\0';

    // Reject any "." or ".." component so the path can't step outside an
    // allowed prefix (e.g. ".../IconServices/../../SpringBoard/IconState.plist").
    for (const char *p = norm; *p; ) {
        if (*p == '/') { p++; continue; }
        const char *seg = p;
        while (*p && *p != '/') p++;
        size_t slen = (size_t)(p - seg);
        if ((slen == 1 && seg[0] == '.') || (slen == 2 && seg[0] == '.' && seg[1] == '.')) {
            return NO;
        }
    }

    for (int i = 0; mg_rm_whitelist[i]; i++) {
        const char *wl = mg_rm_whitelist[i];
        size_t wl_len = strlen(wl);
        if (strncmp(norm, wl, wl_len) == 0 && (norm[wl_len] == '\0' || norm[wl_len] == '/')) {
            return YES;
        }
    }
    return NO;
}

// Delete a path: unlink files (and symlinks); for directories walk with
// opendir/readdir, unlink children, recurse into subdirs, rmdir at the end.
// Only directories require recursive:true. *removed accumulates files+dirs.
// Symlink-safe: every path is lstat()ed before acting, so a symlink is
// unlinked, never followed. Accepted residual risk: a concurrent same-uid
// writer inside /var/mobile/Library/Caches could race the lstat->opendir
// window and redirect a walk - out of scope for a single-user recovery tool
// (such a process could delete these caches itself).
static int mg_rm_path(const char *p, int recursive, int *removed, char *errbuf, size_t errlen) {
    struct stat st;
    if (lstat(p, &st) != 0) {
        snprintf(errbuf, errlen, "lstat failed errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        if (unlink(p) != 0) {
            snprintf(errbuf, errlen, "unlink failed errno=%d (%s)", errno, strerror(errno));
            return -1;
        }
        (*removed)++;
        return 0;
    }
    if (!recursive) {
        snprintf(errbuf, errlen, "is a directory - recursive:true required");
        return -1;
    }

    DIR *d = opendir(p);
    if (!d) {
        snprintf(errbuf, errlen, "opendir failed errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    int rc = 0;
    struct dirent *de;
    char child[PATH_MAX];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        snprintf(child, sizeof(child), "%s/%s", p, de->d_name);
        if (mg_rm_path(child, recursive, removed, errbuf, errlen) != 0) {
            rc = -1;
            break;
        }
    }
    closedir(d);
    if (rc != 0) return rc;
    if (rmdir(p) != 0) {
        snprintf(errbuf, errlen, "rmdir failed errno=%d (%s)", errno, strerror(errno));
        return -1;
    }
    (*removed)++;
    return 0;
}

// Runs one command dict against the live plist; result dict is JSON-safe.
static NSMutableDictionary *mg_execute(NSDictionary *cmd, const char *path) {
    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    NSMutableArray *warnings = [NSMutableArray array];
    NSString *op = cmd[@"op"];
    res[@"op"] = op ?: @"?";

    if ([op isEqualToString:@"respring"]) {
        char ebuf[256];
        int rc = mg_respring(ebuf, sizeof(ebuf));
        res[@"ok"] = @(rc == 0);
        res[@"detail"] = rc == 0 ? @"backboardd killed - respringing"
                                 : [NSString stringWithUTF8String:ebuf];
        return res;
    }

    if ([op isEqualToString:@"status"]) {
        res[@"ok"] = @YES;
        res[@"detail"] = @"ready";
        res[@"path"] = @(path);
        res[@"euid"] = @((int)geteuid());
        res[@"root"] = @(geteuid() == 0 || access(path, W_OK) == 0);
        return res;
    }

    if ([op isEqualToString:@"ls"]) {
        if (!mg_can_write(path)) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"not writable - escape not active";
            return res;
        }
        NSString *dir = cmd[@"path"];
        if (![dir isKindOfClass:[NSString class]] || dir.length == 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"ls needs a path";
            return res;
        }
        res[@"path"] = dir;
        char lebuf[256];
        int truncated = 0;
        NSArray *entries = mg_list_dir([dir UTF8String], &truncated, lebuf, sizeof(lebuf));
        if (!entries) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithUTF8String:lebuf];
            return res;
        }
        res[@"ok"] = @YES;
        res[@"entries"] = entries;
        if (truncated) res[@"truncated"] = @YES;
        return res;
    }

    if ([op isEqualToString:@"rm"]) {
        if (!mg_can_write(path)) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"not writable - escape not active";
            return res;
        }
        NSString *p = cmd[@"path"];
        BOOL recursive = [cmd[@"recursive"] boolValue];
        if (![p isKindOfClass:[NSString class]] || p.length == 0) {
            res[@"ok"] = @NO;
            res[@"reason"] = @"rm needs a path";
            return res;
        }
        const char *cp = [p UTF8String];
        if (!mg_rm_path_allowed(cp)) {
            res[@"ok"] = @NO;
            res[@"reason"] = @"path not under an allowed icon-cache prefix "
                             "(only /var/mobile/Library/Caches/com.apple.IconServices "
                             "or /var/mobile/Library/Caches/com.apple.springboard)";
            return res;
        }
        int removed = 0;
        char rebuf[256];
        TweakLog("[MG] rm op: %s (recursive=%d)", cp, recursive ? 1 : 0);
        if (mg_rm_path(cp, recursive, &removed, rebuf, sizeof(rebuf)) != 0) {
            res[@"ok"] = @NO;
            res[@"reason"] = @"delete failed";
            res[@"detail"] = [NSString stringWithUTF8String:rebuf];
            res[@"removed"] = @(removed);
            return res;
        }
        res[@"ok"] = @YES;
        res[@"path"] = p;
        res[@"removed"] = @(removed);
        return res;
    }

    if ([op isEqualToString:@"restore"]) {
        char ebuf[512];
        char bdir[PATH_MAX];
        if (mg_backup_dir_path(bdir, sizeof(bdir)) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"backup dir path too long";
            return res;
        }
        char orig[PATH_MAX];
        int n = snprintf(orig, sizeof(orig), "%s/OriginalMobileGestalt.plist", bdir);
        if (n < 0 || (size_t)n >= sizeof(orig)) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"original backup path too long";
            return res;
        }
        uint8_t *obuf = NULL;
        size_t olen = 0;
        if (mg_read_raw_file(orig, &obuf, &olen, ebuf, sizeof(ebuf)) != 0) {
            char roll[PATH_MAX];
            int hint = 0;
            if (snprintf(roll, sizeof(roll), "%s/com.apple.MobileGestalt.plist", bdir) < (int)sizeof(roll)) {
                struct stat rst;
                hint = (lstat(roll, &rst) == 0 && S_ISREG(rst.st_mode));
            }
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:
                @"original backup unavailable (%s); restore refused%s",
                ebuf, hint ? " (rolling backup exists but restore uses OriginalMobileGestalt.plist)" : ""];
            mg_add_warning(warnings, "Restore requires Documents/gestalt-backups/OriginalMobileGestalt.plist; it is never overwritten.");
            mg_attach_warnings(res, warnings);
            return res;
        }
        NSData *odata = [NSData dataWithBytes:obuf length:olen];
        free(obuf);
        NSError *perr = nil;
        id obj = [NSPropertyListSerialization propertyListWithData:odata options:0 format:NULL error:&perr];
        if (![obj isKindOfClass:[NSDictionary class]]) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"original backup is not a valid plist dictionary: %s",
                              perr ? [[perr localizedDescription] UTF8String] : "unknown"];
            return res;
        }
        if (mg_validate_plist_for_device((NSDictionary *)obj, ebuf, sizeof(ebuf)) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"refused restore: %s", ebuf];
            return res;
        }
        if (!mg_can_write(path)) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"not writable - escape not active";
            return res;
        }
        if (mg_save_backups(path, ebuf, sizeof(ebuf)) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"pre-restore backup failed: %s", ebuf];
            return res;
        }
        if (mg_write_bytes_atomic(path, (const uint8_t *)odata.bytes, odata.length, ebuf, sizeof(ebuf)) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"restore write failed: %s", ebuf];
            return res;
        }
        res[@"ok"] = @YES;
        res[@"detail"] = @"restored OriginalMobileGestalt.plist and verified read-back";
        res[@"source"] = @(orig);
        res[@"bytes"] = @((unsigned long long)odata.length);
        mg_add_warning(warnings, "Restored original MobileGestalt cache; reboot or respring to apply.");
        mg_add_warning(warnings, "Reset other tools' MobileGestalt tweaks first; revert tweaks before uninstalling this tool.");
        TweakLog("[MG] restore from %s verified (%lu bytes)", orig, (unsigned long)odata.length);
        mg_attach_warnings(res, warnings);
        return res;
    }

    if ([op isEqualToString:@"reset"]) {
        if (!mg_can_write(path)) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"not writable - escape not active";
            return res;
        }
        TweakLog("[MG] reset op: deleting gestalt cache %s", path);
        if (unlink(path) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"delete failed errno=%d (%s)", errno, strerror(errno)];
            return res;
        }
        mg_fsync_parent_dir(path);
        res[@"ok"] = @YES;
        res[@"path"] = @(path);
        res[@"rebootRequired"] = @YES;
        res[@"detail"] = @"deleted gestalt cache; reboot required to regenerate from device tree";
        mg_add_warning(warnings, "WARNING: resetting MobileGestalt deletes the cache and requires a reboot; there is a rare chance of softbricking. Revert/remove other tools' gestalt tweaks first, and revert tweaks before uninstalling this tool.");
        mg_add_warning(warnings, "Original backup preserved at Documents/gestalt-backups/OriginalMobileGestalt.plist.");
        mg_attach_warnings(res, warnings);
        return res;
    }

    // All remaining ops mutate/read the plist.
    char ebuf[512];
    NSMutableDictionary *dict = mg_read_dict(path, ebuf, sizeof(ebuf));
    if (!dict) {
        res[@"ok"] = @NO;
        res[@"detail"] = @(ebuf);
        return res;
    }
    NSMutableDictionary *extra = [dict objectForKey:@"CacheExtra"];
    if (![extra isKindOfClass:[NSMutableDictionary class]]) {
        extra = [NSMutableDictionary dictionary];
        dict[@"CacheExtra"] = extra;
    }

    BOOL mutating = [op isEqualToString:@"set"] || [op isEqualToString:@"unset"] ||
                    [op isEqualToString:@"batch"] || [op isEqualToString:@"set-cachedata"];
    if (mutating) {
        if (mg_validate_plist_for_device(dict, ebuf, sizeof(ebuf)) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"refused: %s", ebuf];
            return res;
        }
    }

    size_t cachedata_off = 0;
    int64_t cachedata_val = 0;
    int cachedata_verify = 0;

    if ([op isEqualToString:@"get"]) {
        NSString *nameOrKey = cmd[@"name"] ?: cmd[@"key"];
        const char *nk = (nameOrKey && [nameOrKey isKindOfClass:[NSString class]])
            ? [nameOrKey UTF8String] : NULL;
        const char *key = NULL;
        const mg_catalog_entry *entry = mg_entry_for_cmd(cmd, &key);
        id val = nil;
        if (key) {
            if (mg_entry_is_nested(entry)) {
                val = [[extra objectForKey:@(key)] objectForKey:@(entry->subkey)];
            } else {
                val = [extra objectForKey:@(key)];
            }
        }
        res[@"ok"] = @YES;
        res[@"found"] = @(val != nil);
        if (val) res[@"value"] = mg_jsonify(val);
        (void)nk;
        return res;
    }

    if ([op isEqualToString:@"get-cachedata"]) {
        NSString *nameOrKey = cmd[@"name"] ?: cmd[@"key"];
        if (![nameOrKey isKindOfClass:[NSString class]] || nameOrKey.length == 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"get-cachedata needs name or key";
            return res;
        }
        const char *key = NULL;
        const mg_catalog_entry *entry = mg_entry_for_cmd(cmd, &key);
        if (!key) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"invalid gestalt key";
            return res;
        }
        id cd = dict[@"CacheData"];
        if (![cd isKindOfClass:[NSData class]]) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"CacheData missing from plist";
            return res;
        }
        const uint8_t *cdbytes = (const uint8_t *)[(NSData *)cd bytes];
        size_t cdlen = [(NSData *)cd length];
        size_t off = 0;
        char feb[256];
        if (mg_find_cachedata_offset_runtime(key, cdlen, &off, feb, sizeof(feb)) != 0) {
            TweakLog("[MG] get-cachedata FAILED for %s: %s", key, feb);
            res[@"ok"] = @NO;
            res[@"key"] = @(key);
            res[@"detail"] = [NSString stringWithFormat:@"CacheData offset lookup failed (fail-closed): %s", feb];
            mg_attach_warnings(res, warnings);
            return res;
        }
        int64_t val = 0;
        if (mg_cachedata_read_value(cdbytes, cdlen, off, &val) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"CacheData read validation failed (fail-closed)";
            return res;
        }
        res[@"ok"] = @YES;
        res[@"found"] = @YES;
        res[@"key"] = @(key);
        res[@"offset"] = @((unsigned long long)off);
        res[@"value"] = @(val);
        res[@"cacheData"] = @YES;
        if (entry) mg_add_entry_warnings(warnings, entry);
        mg_attach_warnings(res, warnings);
        return res;
    }

    if ([op isEqualToString:@"unset"]) {
        int rc = mg_op_unset(extra, cmd, ebuf, sizeof(ebuf));
        res[@"ok"] = @(rc == 0);
        res[@"detail"] = rc == 0 ? @"removed" : @(ebuf);
    } else if ([op isEqualToString:@"set"]) {
        int rc = mg_op_set(extra, cmd, ebuf, sizeof(ebuf));
        res[@"ok"] = @(rc == 0);
        res[@"detail"] = rc == 0 ? @"applied" : @(ebuf);
    } else if ([op isEqualToString:@"batch"]) {
        id ops = cmd[@"ops"];
        int done = 0, failed = 0;
        if ([ops isKindOfClass:[NSArray class]]) {
            for (id item in (NSArray *)ops) {
                if (![item isKindOfClass:[NSDictionary class]]) { failed++; continue; }
                NSString *sub = item[@"op"];
                int rc;
                if ([sub isEqualToString:@"set"]) rc = mg_op_set(extra, item, ebuf, sizeof(ebuf));
                else if ([sub isEqualToString:@"unset"]) rc = mg_op_unset(extra, item, ebuf, sizeof(ebuf));
                else { failed++; continue; }
                if (rc == 0) done++; else failed++;
            }
        }
        res[@"ok"] = @(failed == 0 && done > 0);
        res[@"detail"] = [NSString stringWithFormat:@"%d applied, %d failed", done, failed];
    } else if ([op isEqualToString:@"set-cachedata"]) {
        NSString *nameOrKey = cmd[@"name"] ?: cmd[@"key"];
        if (![nameOrKey isKindOfClass:[NSString class]] || nameOrKey.length == 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"set-cachedata needs name or key";
            return res;
        }
        const char *key = NULL;
        const mg_catalog_entry *entry = mg_entry_for_cmd(cmd, &key);
        if (!key) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"invalid gestalt key";
            return res;
        }
        id v = cmd[@"value"];
        if (!v || [v isKindOfClass:[NSNull class]]) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"set-cachedata needs an integer value";
            return res;
        }
        int64_t val = 0;
        if ([v isKindOfClass:[NSNumber class]]) {
            double dv = [v doubleValue];
            long long ll = [v longLongValue];
            if ((double)ll != dv) {
                res[@"ok"] = @NO;
                res[@"detail"] = @"set-cachedata value must be an integer";
                return res;
            }
            val = (int64_t)ll;
        } else if ([v isKindOfClass:[NSString class]]) {
            const char *vs = [v UTF8String];
            char *end = NULL;
            errno = 0;
            long long ll = strtoll(vs, &end, 0);
            if (errno != 0 || end == vs || !end || *end != '\0') {
                res[@"ok"] = @NO;
                res[@"detail"] = @"set-cachedata value must be an integer";
                return res;
            }
            val = (int64_t)ll;
        } else {
            res[@"ok"] = @NO;
            res[@"detail"] = @"set-cachedata value must be an integer";
            return res;
        }

        id cd = dict[@"CacheData"];
        if (![cd isKindOfClass:[NSData class]]) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"CacheData missing from plist";
            return res;
        }
        size_t cdlen = [(NSData *)cd length];
        NSMutableData *cdm = nil;
        if ([cd isKindOfClass:[NSMutableData class]]) {
            cdm = (NSMutableData *)cd;
        } else {
            cdm = [NSMutableData dataWithData:(NSData *)cd];
            dict[@"CacheData"] = cdm;
        }
        size_t off = 0;
        char feb[256];
        if (mg_find_cachedata_offset_runtime(key, cdlen, &off, feb, sizeof(feb)) != 0) {
            TweakLog("[MG] set-cachedata FAILED for %s: %s", key, feb);
            res[@"ok"] = @NO;
            res[@"key"] = @(key);
            res[@"detail"] = [NSString stringWithFormat:@"CacheData offset lookup failed (fail-closed): %s", feb];
            return res;
        }
        if (mg_cachedata_write_value((uint8_t *)[cdm mutableBytes], cdlen, off, val) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"CacheData write offset validation failed (fail-closed)";
            return res;
        }
        int64_t rb = 0;
        if (mg_cachedata_read_value((const uint8_t *)[cdm bytes], cdlen, off, &rb) != 0 || rb != val) {
            res[@"ok"] = @NO;
            res[@"detail"] = @"CacheData in-memory verify failed";
            return res;
        }
        cachedata_off = off;
        cachedata_val = val;
        cachedata_verify = 1;
        res[@"ok"] = @YES;
        res[@"detail"] = @"applied";
        res[@"key"] = @(key);
        res[@"offset"] = @((unsigned long long)off);
        res[@"value"] = @(val);
        res[@"cacheData"] = @YES;
        if (entry) {
            mg_add_entry_warnings(warnings, entry);
            if (!(entry->flags & MG_FLAG_CACHE_DATA))
                mg_add_warning(warnings, "Catalog key is not flagged cache-data; editing CacheData directly.");
        } else {
            mg_add_warning(warnings, "Raw key: editing CacheData directly; offset resolved from libMobileGestalt and validated.");
        }
        mg_add_global_write_warnings(warnings);
    } else if ([op isEqualToString:@"dump"] || [op isEqualToString:@"export"]) {
        res[@"ok"] = @YES;
        res[@"cacheExtra"] = mg_jsonify(extra);
        res[@"cacheVersion"] = mg_jsonify(dict[@"CacheVersion"]);
    } else {
        res[@"ok"] = @NO;
        res[@"detail"] = [NSString stringWithFormat:@"unknown op %@", op];
        return res;
    }

    // Persist on success (dump/export don't mutate - skip the write).
    if ([res[@"ok"] boolValue] && ![op isEqualToString:@"dump"] && ![op isEqualToString:@"export"]) {
        if (mg_save_backups(path, ebuf, sizeof(ebuf)) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"backup failed: %s", ebuf];
            mg_attach_warnings(res, warnings);
            return res;
        }
        if (mg_write_dict(path, dict, ebuf, sizeof(ebuf)) != 0) {
            res[@"ok"] = @NO;
            res[@"detail"] = [NSString stringWithFormat:@"write failed: %s", ebuf];
            mg_attach_warnings(res, warnings);
            return res;
        }
        if (cachedata_verify) {
            char veb[512];
            NSMutableDictionary *vd = mg_read_dict(path, veb, sizeof(veb));
            id vcd = vd ? vd[@"CacheData"] : nil;
            int64_t diskv = 0;
            if (!vcd || ![vcd isKindOfClass:[NSData class]] ||
                mg_cachedata_read_value((const uint8_t *)[(NSData *)vcd bytes],
                                        [(NSData *)vcd length],
                                        cachedata_off, &diskv) != 0 ||
                diskv != cachedata_val) {
                res[@"ok"] = @NO;
                res[@"detail"] = @"CacheData read-back verify FAILED after write";
                mg_attach_warnings(res, warnings);
                return res;
            }
            res[@"verified"] = @YES;
        }
    }

    if ([op isEqualToString:@"set"] || [op isEqualToString:@"unset"] || [op isEqualToString:@"batch"]) {
        if ([op isEqualToString:@"batch"]) {
            id ops = cmd[@"ops"];
            if ([ops isKindOfClass:[NSArray class]]) {
                for (id item in (NSArray *)ops) {
                    if (![item isKindOfClass:[NSDictionary class]]) continue;
                    const char *key = NULL;
                    const mg_catalog_entry *entry = mg_entry_for_cmd(item, &key);
                    if (entry) mg_add_entry_warnings(warnings, entry);
                }
            }
            res[@"detail"] = [NSString stringWithFormat:@"%@ - see mg-state dump", res[@"detail"]];
        } else {
            const char *key = NULL;
            const mg_catalog_entry *entry = mg_entry_for_cmd(cmd, &key);
            if (entry) mg_add_entry_warnings(warnings, entry);
            id val = nil;
            if (key) {
                if (mg_entry_is_nested(entry)) {
                    val = [[extra objectForKey:@(key)] objectForKey:@(entry->subkey)];
                } else {
                    val = [extra objectForKey:@(key)];
                }
            }
            if (val) res[@"value"] = mg_jsonify(val);
        }
        mg_add_global_write_warnings(warnings);
    }
    mg_attach_warnings(res, warnings);

    return res;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

int mg_apply_command_json(const char *json_cmd, char *result_buf, size_t result_len) {
    if (result_buf && result_len > 0) result_buf[0] = '\0';
    if (!json_cmd) return -1;

    NSError *err = nil;
    id cmd = [NSJSONSerialization JSONObjectWithData:
              [NSData dataWithBytes:json_cmd length:strlen(json_cmd)]
              options:NSJSONReadingMutableContainers error:&err];
    if (![cmd isKindOfClass:[NSDictionary class]]) {
        if (result_buf && result_len > 0) {
            snprintf(result_buf, result_len, "{\"ok\":false,\"detail\":\"cmd json parse failed\"}");
        }
        return -1;
    }

    const char *path = mg_find_plist_path();
    if (!path) {
        if (result_buf && result_len > 0) {
            snprintf(result_buf, result_len,
                     "{\"ok\":false,\"detail\":\"gestalt cache not found on this device\"}");
        }
        return -1;
    }

    NSMutableDictionary *res = mg_execute((NSDictionary *)cmd, path);

    if ([res[@"op"] isEqualToString:@"respring"]) {
        // Nothing more to write - the device is going away.
        TweakLog("[MG] respring issued");
    }

    NSData *out = [NSJSONSerialization dataWithJSONObject:res options:0 error:&err];
    NSString *outStr = out ? [[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding] : nil;
    if (!outStr) {
        if (result_buf && result_len > 0) {
            snprintf(result_buf, result_len, "{\"ok\":false,\"detail\":\"result serialize failed\"}");
        }
        return -1;
    }
    TweakLog("[MG] op %s -> %s", [[res[@"op"] description] UTF8String],
             [res[@"ok"] boolValue] ? "OK" : "FAILED");
    if (result_buf && result_len > 0) {
        if (outStr.length >= result_len) {
            // Never hand the host a truncated JSON blob - say so instead.
            snprintf(result_buf, result_len,
                     "{\"ok\":false,\"detail\":\"result too large for buffer (%lu bytes)\"}",
                     (unsigned long)outStr.length);
        } else {
            snprintf(result_buf, result_len, "%s", [outStr UTF8String]);
        }
    }
    return [res[@"ok"] boolValue] ? 0 : -1;
}

static int mg_file_write_json(const char *path, id obj) {
    NSError *err = nil;
    NSData *out = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
    if (!out) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    size_t left = out.length;
    const uint8_t *bytes = out.bytes;
    while (left > 0) {
        ssize_t n = write(fd, bytes + (out.length - left), left);
        if (n < 0) { if (errno == EINTR) continue; close(fd); return -1; }
        left -= (size_t)n;
    }
    fsync(fd);
    close(fd);
    return 0;
}

int mg_poll_commands(void) {
    // Only meaningful after the kernel escape (root creds). Cheap probe:
    // the cache must be writable, otherwise leave any pending command for a
    // later tick (the host keeps polling).
    const char *path = mg_find_plist_path();
    if (!path) return 0;
    if (access(path, R_OK | W_OK) != 0) return -1;  // not escaped yet

    static _Atomic int busy = 0;
    if (atomic_exchange(&busy, 1)) return 0;  // previous tick still processing
    int rc = 0;

    NSString *docs = mg_docs();
    NSArray *files = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:docs error:NULL];
    NSString *cmdFile = nil;
    for (NSString *f in files) {
        if ([f hasPrefix:@MG_CMD_PREFIX] && [f hasSuffix:@".json"]) {
            cmdFile = f;
            break;
        }
    }
    if (!cmdFile) {
        atomic_store(&busy, 0);
        return 0;
    }

    NSString *cmdPath = [docs stringByAppendingPathComponent:cmdFile];
    NSData *cmdData = [NSData dataWithContentsOfFile:cmdPath];
    if (!cmdData) {
        // Unreadable/zero-length cmd: consume it to avoid a retry storm.
        [[NSFileManager defaultManager] removeItemAtPath:cmdPath error:NULL];
        atomic_store(&busy, 0);
        return 0;
    }

    TweakLog("[MG] processing %s", [cmdFile UTF8String]);

    // Token = everything between "mg-cmd-" and ".json"
    NSRange range = NSMakeRange([@MG_CMD_PREFIX length],
                                cmdFile.length - [@MG_CMD_PREFIX length] - [@".json" length]);
    NSString *token = [cmdFile substringWithRange:range];

    char cmdBuf[65536];
    NSUInteger n = MIN(cmdData.length, sizeof(cmdBuf) - 1);
    memcpy(cmdBuf, cmdData.bytes, n);
    cmdBuf[n] = '\0';

    // 4MB heap result buffer: dump/export return the full CacheExtra JSON.
    char *resultBuf = malloc(4 * 1024 * 1024);
    if (!resultBuf) {
        atomic_store(&busy, 0);
        return -1;
    }
    int exec_rc = mg_apply_command_json(cmdBuf, resultBuf, 4 * 1024 * 1024);

    NSString *resultName = [NSString stringWithFormat:@MG_RESULT_PREFIX"%@.json", token];
    NSString *stateName = [NSString stringWithFormat:@MG_STATE_PREFIX"%@.json", token];
    NSString *resultPath = [docs stringByAppendingPathComponent:resultName];
    NSString *statePath = [docs stringByAppendingPathComponent:stateName];

    id resultObj = nil;
    if (resultBuf[0]) {
        NSError *jerr = nil;
        resultObj = [NSJSONSerialization JSONObjectWithData:
                     [NSData dataWithBytes:resultBuf length:strlen(resultBuf)]
                     options:0 error:&jerr];
    }
    if (!resultObj) resultObj = @{ @"ok": @NO, @"detail": @"no result payload" };

    // Sidecar state dump for set/unset/batch so the host can show the whole
    // CacheExtra after an apply.
    if (exec_rc == 0) {
        const char *path2 = mg_find_plist_path();
        char ebuf[256];
        NSMutableDictionary *dict = path2 ? mg_read_dict(path2, ebuf, sizeof(ebuf)) : nil;
        if (dict) {
            NSMutableDictionary *extra = dict[@"CacheExtra"];
            if ([extra isKindOfClass:[NSMutableDictionary class]]) {
                NSMutableDictionary *state = [NSMutableDictionary dictionary];
                state[@"cacheExtra"] = mg_jsonify(extra);
                mg_file_write_json([statePath UTF8String], state);
            }
        }
    }

    mg_file_write_json([resultPath UTF8String], resultObj);
    [[NSFileManager defaultManager] removeItemAtPath:cmdPath error:NULL];
    free(resultBuf);
    rc = 1;

    atomic_store(&busy, 0);
    return rc;
}
