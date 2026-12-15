#ifndef W0LFSWORD_HUB_PANIC_H
#define W0LFSWORD_HUB_PANIC_H

// L6.4 — host-testable iOS .ips crash/panic parser + classifier.
//
// Ports the essential classification from scripts/panic_analyzer.py:
//   * modern .ips files are NDJSON-ish (a small header object followed by the
//     report object; or multiple objects); pick the largest valid object;
//   * extract panicString / ktriageinfo / bug_type / exception / termination /
//     faulting-thread frames / osVersion;
//   * classify into SEP / KERNEL / MTE / USERSPACE / UNKNOWN with the known
//     CVE / BB signature table;
//   * raw text panic logs fall back to the whole-text haystack.
//
// Pure C (no Foundation) so the same file compiled into the iOS app is tested
// on the host with tests/hub_panic_host_test.c.

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HUB_PANIC_MAX_ENTRIES 32
#define HUB_PANIC_PATH_MAX    512
#define HUB_PANIC_NAME_MAX    160
#define HUB_PANIC_STR_MAX     256
#define HUB_PANIC_SIG_MAX     240
#define HUB_PANIC_ERR_MAX     160

typedef struct {
    char file_path[HUB_PANIC_PATH_MAX];
    char file_name[HUB_PANIC_NAME_MAX];
    char kind[16];          // KERNEL / SEP / MTE / USERSPACE / UNKNOWN
    char cve[32];           // CVE id or "-"
    char bb[24];            // BB id or "-"
    char note[192];
    char signature[HUB_PANIC_SIG_MAX];
    char ios[96];
    char xnu[160];
    char exception[96];
    char termination[160];
    char capture[64];
    char bug_type[32];
    char parse_error[HUB_PANIC_ERR_MAX]; // empty when parsed_ok
    int parsed_ok;
    size_t file_size;
} hub_panic_entry_t;

typedef struct {
    size_t count;
    size_t parse_errors;
    hub_panic_entry_t entries[HUB_PANIC_MAX_ENTRIES];
} hub_panic_list_t;

// Parse an in-memory buffer (NDJSON .ips or raw text panic log). `name` is
// used for file_name (may be NULL). Returns 0 when a usable object/text was
// parsed (even if the verdict is UNKNOWN), -1 on malformed/empty input (out is
// still filled with parse_error and kind UNKNOWN).
int hub_panic_parse_buffer(const char *data, size_t len, const char *name,
                           hub_panic_entry_t *out);

// Parse a file from disk. Returns 0 on success, -1 on open/read/parse error
// (out->parse_error is filled).
int hub_panic_parse_file(const char *path, hub_panic_entry_t *out);

// Scan a directory (non-recursive) for crash/panic files and append parsed
// entries to list. Returns the number of entries added (>=0), or -1 when the
// directory cannot be opened (errno preserved).
int hub_panic_scan_dir(const char *dir, hub_panic_list_t *list);

// Format one entry / the whole bundle as JSON. Returns bytes written
// (excluding NUL), or -1 on bad args / buffer truncation.
int hub_panic_format_entry_json(const hub_panic_entry_t *e, char *buf, size_t bufsz);
int hub_panic_format_bundle_json(const hub_panic_list_t *list,
                                 const char *generated_utc,
                                 const char *scanned_note,
                                 char *buf, size_t bufsz);

// Export the JSON bundle to `path` (0600, fsync'd). Returns 0 on success.
int hub_panic_export_bundle(const hub_panic_list_t *list,
                            const char *path,
                            const char *generated_utc,
                            const char *scanned_note);

#ifdef __cplusplus
}
#endif

#endif /* W0LFSWORD_HUB_PANIC_H */
