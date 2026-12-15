//
//  mobilegestalt.h
//  W0lfSword - MobileGestalt editing module (Chain F kernel-route impl)
//
//  On-device MobileGestalt cache editor for the non-jailbroken Filza Arctic
//  path (and any path where this process holds root creds after the kernel
//  escape). Replaces com.apple.MobileGestalt.plist CacheExtra/CacheData
//  entries atomically (mkstemp in the same directory, fchmod/fchown, fsync,
//  rename, read-back verify, rollback) and can respring via backboardd.
//  Also exposes ls (list any directory via raw POSIX) and rm (delete
//  icon-cache dirs under a strict whitelist) for white-icon recovery.
//
//  Ops (JSON {"op": ...}):
//    status | get | set | unset | batch | dump | export | respring
//    ls | rm                         (raw POSIX debug/recovery)
//    restore                         restore Documents/gestalt-backups/
//                                    OriginalMobileGestalt.plist (validated,
//                                    verified read-back; original is never
//                                    overwritten by edits)
//    reset                           delete the cache plist (reboot warning)
//    get-cachedata | set-cachedata   read/write an 8-byte CacheData slot by
//                                    catalog name or raw key; the offset is
//                                    resolved fresh from libMobileGestalt's
//                                    Mach-O const data and validated
//                                    fail-closed (bounds/alignment/ambiguity)
//  Mutations verify CacheVersion == device BuildVersion and
//  ThinningProductType (0+nc/Udy4WNG8S+Q7a/s1A) == device ProductType when
//  available, and keep Documents/gestalt-backups/OriginalMobileGestalt.plist
//  (first-run, never overwritten) plus a pre-edit rolling backup
//  (com.apple.MobileGestalt.plist). Results may include a "warnings" array.
//
//  Host drives it by dropping a command JSON into the app's Documents dir:
//    mg-cmd-<token>.json   -> processed by mg_poll_commands() (called from
//                             the tweak's 0.5s HUD timer tick)
//    mg-result-<token>.json -> written when the command ran (same token)
//  Command files are only consumed once the process can actually write the
//  gestalt cache (kernel escape active); before that they are left in place
//  so the host can keep polling.
//
//  Reference ground truth (2026-09): bl_sbx / SparseBoxPlus prove the cache
//  plist at systemgroup.com.apple.mobilegestaltcache/Library/Caches/ is
//  mobile-writable through iOS 26.2b1 and edits stick after a respring — so
//  the same file is trivially writable with root creds on 26.0.1.
//

#ifndef MOBILEGESTALT_H
#define MOBILEGESTALT_H

#include <stddef.h>

// Poll Documents/mg-cmd-*.json once. Returns 1 if a command file was
// consumed (result written), 0 if nothing to do, -1 if a command file
// exists but this process cannot write the gestalt cache yet (left for a
// later tick). Safe to call every timer tick.
int mg_poll_commands(void);

// Direct API (used by tests / future in-app UI). All return 0 on success.
// value JSON shapes: bool/int/string; Data is passed base64 in {"$b64": "..."}.
int mg_apply_command_json(const char *json_cmd, char *result_buf, size_t result_len);

#endif /* MOBILEGESTALT_H */
