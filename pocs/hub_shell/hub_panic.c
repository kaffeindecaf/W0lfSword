// hub_panic.c — L6.4 iOS .ips parser / panic classifier (pure C).
//
// Mirrors the useful part of scripts/panic_analyzer.py without a JSON library:
// scan top-level JSON objects with a string/escape-aware brace matcher, keep
// the largest valid object as the report, pull out the handful of fields the
// classifier needs, and match the same priority-ordered signature table.

#include "hub_panic.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HUB_PANIC_MAX_FILE_BYTES (4u * 1024u * 1024u)
#define HUB_PANIC_MAX_OBJECTS    16

static void copy_str(char *dst, size_t dstsz, const char *src) {
    if (!dst || dstsz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    strncpy(dst, src, dstsz - 1);
    dst[dstsz - 1] = '\0';
}

static const char *base_name(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static void append_bounded(char *dst, size_t dstsz, size_t *pos, const char *src) {
    if (!src || !src[0] || *pos >= dstsz) return;
    size_t n = strlen(src);
    if (n > dstsz - 1 - *pos) n = dstsz - 1 - *pos;
    memcpy(dst + *pos, src, n);
    *pos += n;
    dst[*pos] = '\0';
}

// --- case-insensitive matching ---

static int ci_contains(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

// Approximates the Python regex "slide.?walk" (case-insensitive).
static int ci_contains_slide_walk(const char *hay) {
    if (!hay) return 0;
    for (const char *p = hay; *p; p++) {
        if (tolower((unsigned char)p[0]) != 's') continue;
        const char *q = p;
        const char *pat = "slide";
        int ok = 1;
        for (int i = 0; pat[i]; i++) {
            if (!q[i] || tolower((unsigned char)q[i]) != pat[i]) { ok = 0; break; }
        }
        if (!ok) continue;
        q += 5;
        if (q[0] && tolower((unsigned char)q[0]) != 'w') q++; // optional single char
        if (tolower((unsigned char)q[0]) == 'w' &&
            tolower((unsigned char)q[1]) == 'a' &&
            tolower((unsigned char)q[2]) == 'l' &&
            tolower((unsigned char)q[3]) == 'k') {
            return 1;
        }
    }
    return 0;
}

// --- tiny JSON span scanner ---

static size_t skip_ws(const char *s, size_t len, size_t i) {
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
    return i;
}

// start points at an opening quote; end is the index AFTER the closing quote.
static int json_string_end(const char *s, size_t len, size_t start, size_t *end) {
    if (start >= len || s[start] != '"') return -1;
    int esc = 0;
    for (size_t i = start + 1; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (esc) {
            esc = 0;
            continue;
        }
        if (c == '\\') {
            esc = 1;
            continue;
        }
        if (c == '"') {
            *end = i + 1;
            return 0;
        }
    }
    return -1;
}

static int json_container_end(const char *s, size_t len, size_t start,
                              char open, char close, size_t *end) {
    if (start >= len || s[start] != open) return -1;
    int depth = 0;
    int in_str = 0;
    int esc = 0;
    for (size_t i = start; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (in_str) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') in_str = 0;
            continue;
        }
        if (c == '"') { in_str = 1; continue; }
        if (c == (unsigned char)open) depth++;
        else if (c == (unsigned char)close) {
            depth--;
            if (depth == 0) {
                *end = i + 1;
                return 0;
            }
        }
    }
    return -1;
}

// Find a value span for a key starting the scan at `from`. Keys can be nested;
// string values are skipped atomically so a "key" inside a string never matches.
static int json_find_key_span_from(const char *s, size_t len, size_t from,
                                   const char *key, size_t *val_start,
                                   size_t *val_end) {
    if (!s || !key) return 0;
    size_t klen = strlen(key);
    size_t i = from;
    while (i < len) {
        if (s[i] != '"') { i++; continue; }
        size_t str_end = 0;
        if (json_string_end(s, len, i, &str_end) != 0) break;
        size_t content_len = (str_end - i >= 2) ? (str_end - i - 2) : 0;
        size_t after = skip_ws(s, len, str_end);
        if (after < len && s[after] == ':') {
            if (content_len == klen && memcmp(s + i + 1, key, klen) == 0) {
                size_t v = skip_ws(s, len, after + 1);
                if (v >= len) return 0;
                size_t ve = v;
                if (s[v] == '"') {
                    if (json_string_end(s, len, v, &ve) != 0) return 0;
                } else if (s[v] == '{') {
                    if (json_container_end(s, len, v, '{', '}', &ve) != 0) return 0;
                } else if (s[v] == '[') {
                    if (json_container_end(s, len, v, '[', ']', &ve) != 0) return 0;
                } else {
                    while (ve < len && s[ve] != ',' && s[ve] != '}' && s[ve] != ']' &&
                           s[ve] != ' ' && s[ve] != '\t' && s[ve] != '\r' && s[ve] != '\n') {
                        ve++;
                    }
                }
                *val_start = v;
                *val_end = ve;
                return 1;
            }
        }
        i = str_end;
    }
    return 0;
}

static int json_find_key_span(const char *s, size_t len, const char *key,
                              size_t *val_start, size_t *val_end) {
    return json_find_key_span_from(s, len, 0, key, val_start, val_end);
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Decode a JSON string body s[start..end) (without surrounding quotes) into out.
static void json_decode_string(const char *s, size_t start, size_t end,
                               char *out, size_t outsz) {
    size_t pos = 0;
    if (!out || outsz == 0) return;
    out[0] = '\0';
    for (size_t i = start; i < end && pos + 1 < outsz; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c != '\\') {
            out[pos++] = (char)c;
            continue;
        }
        if (i + 1 >= end) break;
        char e = s[++i];
        switch (e) {
            case '"':  out[pos++] = '"'; break;
            case '\\': out[pos++] = '\\'; break;
            case '/':  out[pos++] = '/'; break;
            case 'b':  out[pos++] = '\b'; break;
            case 'f':  out[pos++] = '\f'; break;
            case 'n':  out[pos++] = '\n'; break;
            case 'r':  out[pos++] = '\r'; break;
            case 't':  out[pos++] = '\t'; break;
            case 'u': {
                if (i + 4 < end) {
                    int h0 = hex_val(s[i + 1]), h1 = hex_val(s[i + 2]);
                    int h2 = hex_val(s[i + 3]), h3 = hex_val(s[i + 4]);
                    if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
                        unsigned cp = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                        out[pos++] = (cp >= 0x20 && cp < 0x7f) ? (char)cp : '?';
                    }
                    i += 4;
                }
                break;
            }
            default: out[pos++] = e; break;
        }
    }
    out[pos] = '\0';
}

// Extract a string, number, or array-of-strings value span into out.
static int json_extract_value(const char *s, size_t start, size_t end,
                              char *out, size_t outsz) {
    if (!out || outsz == 0) return 0;
    out[0] = '\0';
    if (start >= end) return 0;

    if (s[start] == '"') {
        size_t str_end = 0;
        if (json_string_end(s, end, start, &str_end) != 0) return 0;
        json_decode_string(s, start + 1, str_end - 1, out, outsz);
        return 1;
    }

    if (s[start] == '[') {
        size_t pos = 0;
        size_t i = start + 1;
        while (i < end && s[i] != ']') {
            i = skip_ws(s, end, i);
            if (i >= end || s[i] == ']') break;
            if (s[i] == '"') {
                size_t str_end = 0;
                if (json_string_end(s, end, i, &str_end) != 0) break;
                char tmp[512];
                json_decode_string(s, i + 1, str_end - 1, tmp, sizeof tmp);
                if (pos > 0 && pos + 1 < outsz) out[pos++] = '\n';
                append_bounded(out, outsz, &pos, tmp);
                i = str_end;
            } else {
                size_t tok_start = i;
                while (i < end && s[i] != ',' && s[i] != ']') i++;
                size_t tok_end = i;
                while (tok_end > tok_start &&
                       (s[tok_end - 1] == ' ' || s[tok_end - 1] == '\t' ||
                        s[tok_end - 1] == '\r' || s[tok_end - 1] == '\n')) {
                    tok_end--;
                }
                char tmp[128];
                size_t n = tok_end - tok_start;
                if (n >= sizeof tmp) n = sizeof tmp - 1;
                memcpy(tmp, s + tok_start, n);
                tmp[n] = '\0';
                if (pos > 0 && pos + 1 < outsz) out[pos++] = '\n';
                append_bounded(out, outsz, &pos, tmp);
            }
            i = skip_ws(s, end, i);
            if (i < end && s[i] == ',') i++;
        }
        return out[0] != '\0';
    }

    // Number / bool / null / object raw copy (object rare for these fields).
    size_t n = end - start;
    if (n >= outsz) n = outsz - 1;
    memcpy(out, s + start, n);
    out[n] = '\0';
    return 1;
}

static int json_get_string_field(const char *s, size_t len, const char *key,
                                 char *out, size_t outsz) {
    size_t vs = 0, ve = 0;
    if (!json_find_key_span(s, len, key, &vs, &ve)) return 0;
    return json_extract_value(s, vs, ve, out, outsz);
}

// Collect up to max_count string values for a key (used for frame symbols).
static void json_collect_key_strings(const char *s, size_t len, const char *key,
                                     char *out, size_t outsz, int max_count) {
    if (!out || outsz == 0) return;
    size_t pos = strlen(out);
    int found = 0;
    size_t from = 0;
    while (found < max_count && from < len) {
        size_t vs = 0, ve = 0;
        if (!json_find_key_span_from(s, len, from, key, &vs, &ve)) break;
        if (s[vs] == '"') {
            char tmp[256];
            if (json_extract_value(s, vs, ve, tmp, sizeof tmp) && tmp[0]) {
                if (pos > 0 && pos + 1 < outsz) out[pos++] = ' ';
                append_bounded(out, outsz, &pos, tmp);
                found++;
            }
        }
        from = ve > vs ? ve : vs + 1;
    }
}

// Extract a nested string field inside an object value span.
static int json_get_nested_string(const char *s, size_t len, const char *obj_key,
                                  const char *field, char *out, size_t outsz) {
    size_t os = 0, oe = 0;
    if (!json_find_key_span(s, len, obj_key, &os, &oe)) return 0;
    if (os >= oe || s[os] != '{') return 0;
    return json_get_string_field(s + os, oe - os, field, out, outsz);
}

// --- classification ---

static void set_verdict(hub_panic_entry_t *out, const char *kind,
                        const char *cve, const char *bb, const char *note) {
    copy_str(out->kind, sizeof out->kind, kind);
    copy_str(out->cve, sizeof out->cve, cve);
    copy_str(out->bb, sizeof out->bb, bb);
    copy_str(out->note, sizeof out->note, note);
}

static void classify(hub_panic_entry_t *out, const char *hay,
                     int has_panic_text, const char *exception_desc) {
    if (ci_contains(hay, "SEP Panic") || ci_contains(hay, ":sks /sks") ||
        ci_contains(hay, "sks /sks")) {
        set_verdict(out, "SEP", "-", "BB-036",
                    "SEP firmware panic (AppleKeyStore selector-2 exhaustion, ~41 calls)");
        return;
    }
    if (ci_contains(hay, "0x0006fe9") || ci_contains(hay, "0x0006fea7")) {
        set_verdict(out, "SEP", "-", "BB-036",
                    "SEP SKS panic address range (0x0006fe9x/0x0006fea7)");
        return;
    }
    if (ci_contains(hay, "AppleJPEGDriver")) {
        set_verdict(out, "KERNEL", "CVE-2026-20687", "BB-033",
                    "AppleJPEGDriver kernel UAF - stale queue node (patched iOS 26.4)");
        return;
    }
    if (ci_contains(hay, "tag check fault") || ci_contains(hay, "MTE") ||
        ci_contains(hay, "mted")) {
        set_verdict(out, "MTE", "-", "-",
                    "Memory Tagging Extension fault (A19/M5 era)");
        return;
    }
    if (ci_contains(hay, "vm_shared_region_slide_page_v5") ||
        ci_contains(hay, "reslide") || ci_contains_slide_walk(hay)) {
        set_verdict(out, "KERNEL", "CVE-2026-43724", "BB-034",
                    "DirtySlide - dyld v5 slide-walk OOB (patched macOS 26.5.2)");
        return;
    }
    if (ci_contains(hay, "cluster_read_ext") ||
        ci_contains(hay, "cluster_write_ext") ||
        ci_contains(hay, "UPL_PHYS_CONTIG")) {
        set_verdict(out, "KERNEL", "CVE-2025-43520", "-",
                    "DarkSword class - VFS cluster TOCTOU (patched iOS 26.1)");
        return;
    }
    if (ci_contains(hay, "0x4141414141414151") || ci_contains(hay, "EXC_GUARD")) {
        set_verdict(out, "USERSPACE", "CVE-2026-28990", "BB-035",
                    "EXR ImageIO int-overflow heap overflow (patched iOS 26.5)");
        return;
    }
    if (ci_contains(hay, "containermanagerd") || ci_contains(hay, "MCM") ||
        ci_contains(hay, "MobileHouseArrest")) {
        set_verdict(out, "USERSPACE", "-", "BB-032/037",
                    "containermanagerd traversal / MHA container lease activity");
        return;
    }

    if (has_panic_text || ci_contains(hay, "panic(cpu") ||
        ci_contains(hay, "panicString") || ci_contains(hay, "kernel panic")) {
        set_verdict(out, "KERNEL", "-", "-", "kernel panic (no known mapping)");
    } else if (exception_desc && exception_desc[0]) {
        char note[192];
        snprintf(note, sizeof note, "app crash: %s", exception_desc);
        set_verdict(out, "USERSPACE", "-", "-", note);
    } else {
        set_verdict(out, "UNKNOWN", "-", "-", "no recognizable signature");
    }
}

static void extract_xnu_from_text(const char *hay, char *out, size_t outsz) {
    out[0] = '\0';
    if (!hay) return;
    const char *p = strstr(hay, "Darwin Kernel Version");
    if (!p) return;
    size_t pos = 0;
    for (const char *q = p; *q && *q != '\n' && *q != '\r' && pos + 1 < outsz; q++) {
        out[pos++] = *q;
    }
    out[pos] = '\0';
}

static void first_nonempty_line(const char *s, char *out, size_t outsz) {
    out[0] = '\0';
    if (!s) return;
    while (*s) {
        while (*s == '\n' || *s == '\r' || *s == ' ' || *s == '\t') s++;
        if (!*s) break;
        const char *end = s;
        while (*end && *end != '\n' && *end != '\r') end++;
        size_t n = (size_t)(end - s);
        if (n > outsz - 1) n = outsz - 1;
        memcpy(out, s, n);
        out[n] = '\0';
        // Trim trailing whitespace.
        while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '\t')) out[--n] = '\0';
        if (n > 0) return;
        s = end;
    }
}

static void parse_ips_text(const char *data, size_t len, hub_panic_entry_t *out,
                           const char *header, size_t header_len,
                           const char *report, size_t report_len) {
    char panic_str[4096];
    char ktriage[1024];
    char termination[512];
    char exc_type[128];
    char exc_signal[64];
    char exc_desc[192];
    char frames[1024];
    char ios_ver[64];
    char ios_build[64];
    char os_string[96];
    char capture[64];
    char bug_type[32];

    panic_str[0] = ktriage[0] = termination[0] = '\0';
    exc_type[0] = exc_signal[0] = exc_desc[0] = frames[0] = '\0';
    ios_ver[0] = ios_build[0] = os_string[0] = capture[0] = bug_type[0] = '\0';

    if (!json_get_string_field(report, report_len, "panicString", panic_str, sizeof panic_str) ||
        !panic_str[0]) {
        json_get_string_field(report, report_len, "ktriageinfo", ktriage, sizeof ktriage);
    }
    if (!panic_str[0] && header_len) {
        if (!json_get_string_field(header, header_len, "panicString", panic_str, sizeof panic_str))
            json_get_string_field(header, header_len, "ktriageinfo", ktriage, sizeof ktriage);
    }
    if (!panic_str[0] && !ktriage[0]) {
        // Some reports put panic text under "bug_type"/"panic" style fields.
        json_get_string_field(report, report_len, "panic", panic_str, sizeof panic_str);
    }

    if (!json_get_string_field(report, report_len, "bug_type", bug_type, sizeof bug_type) &&
        header_len) {
        json_get_string_field(header, header_len, "bug_type", bug_type, sizeof bug_type);
    }

    json_get_nested_string(report, report_len, "termination", "reason",
                           termination, sizeof termination);
    json_get_nested_string(report, report_len, "exception", "type",
                           exc_type, sizeof exc_type);
    if (!exc_type[0]) json_get_nested_string(report, report_len, "exception", "signal",
                                             exc_signal, sizeof exc_signal);
    else json_get_nested_string(report, report_len, "exception", "signal",
                                exc_signal, sizeof exc_signal);
    if (!exc_type[0] && !exc_signal[0]) {
        // Some crash reports have a plain string exception.
        json_get_string_field(report, report_len, "exception", exc_type, sizeof exc_type);
    }
    if (exc_type[0] || exc_signal[0]) {
        snprintf(exc_desc, sizeof exc_desc, "%.80s signal=%.40s", exc_type, exc_signal);
    }

    json_collect_key_strings(report, report_len, "symbol", frames, sizeof frames, 8);

    if (!json_get_nested_string(report, report_len, "osVersion", "version",
                                ios_ver, sizeof ios_ver)) {
        if (!json_get_string_field(report, report_len, "os_version", os_string, sizeof os_string) &&
            header_len) {
            json_get_string_field(header, header_len, "os_version", os_string, sizeof os_string);
        }
    }
    json_get_nested_string(report, report_len, "osVersion", "build",
                           ios_build, sizeof ios_build);

    if (!json_get_string_field(report, report_len, "captureTime", capture, sizeof capture) &&
        header_len) {
        json_get_string_field(header, header_len, "timestamp", capture, sizeof capture);
    }

    if (ios_ver[0]) {
        if (ios_build[0]) snprintf(out->ios, sizeof out->ios, "%.64s (%.20s)", ios_ver, ios_build);
        else copy_str(out->ios, sizeof out->ios, ios_ver);
    } else if (os_string[0]) {
        copy_str(out->ios, sizeof out->ios, os_string);
    }
    if (exc_desc[0]) copy_str(out->exception, sizeof out->exception, exc_desc);
    if (termination[0]) copy_str(out->termination, sizeof out->termination, termination);
    if (capture[0]) copy_str(out->capture, sizeof out->capture, capture);
    if (bug_type[0]) copy_str(out->bug_type, sizeof out->bug_type, bug_type);

    char hay[8192];
    size_t hpos = 0;
    hay[0] = '\0';
    append_bounded(hay, sizeof hay, &hpos, panic_str);
    if (hpos + 2 < sizeof hay) append_bounded(hay, sizeof hay, &hpos, "\n");
    append_bounded(hay, sizeof hay, &hpos, ktriage);
    if (hpos + 2 < sizeof hay) append_bounded(hay, sizeof hay, &hpos, "\n");
    append_bounded(hay, sizeof hay, &hpos, bug_type);
    if (hpos + 2 < sizeof hay) append_bounded(hay, sizeof hay, &hpos, "\n");
    append_bounded(hay, sizeof hay, &hpos, termination);
    if (hpos + 2 < sizeof hay) append_bounded(hay, sizeof hay, &hpos, "\n");
    append_bounded(hay, sizeof hay, &hpos, exc_type);
    append_bounded(hay, sizeof hay, &hpos, " ");
    append_bounded(hay, sizeof hay, &hpos, exc_signal);
    if (hpos + 2 < sizeof hay) append_bounded(hay, sizeof hay, &hpos, "\n");
    append_bounded(hay, sizeof hay, &hpos, frames);

    extract_xnu_from_text(hay, out->xnu, sizeof out->xnu);

    int has_panic_text = (panic_str[0] != '\0' || ktriage[0] != '\0');
    classify(out, hay, has_panic_text, exc_desc);

    if (panic_str[0]) first_nonempty_line(panic_str, out->signature, sizeof out->signature);
    else if (ktriage[0]) first_nonempty_line(ktriage, out->signature, sizeof out->signature);
    else if (hay[0]) first_nonempty_line(hay, out->signature, sizeof out->signature);
    else copy_str(out->signature, sizeof out->signature, out->file_name);
    (void)data;
    (void)len;
}

int hub_panic_parse_buffer(const char *data, size_t len, const char *name,
                           hub_panic_entry_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    copy_str(out->file_name, sizeof out->file_name, name ? base_name(name) : "");
    copy_str(out->file_path, sizeof out->file_path, name ? name : "");
    copy_str(out->kind, sizeof out->kind, "UNKNOWN");
    copy_str(out->cve, sizeof out->cve, "-");
    copy_str(out->bb, sizeof out->bb, "-");

    if (!data || len == 0) {
        copy_str(out->parse_error, sizeof out->parse_error, "empty file");
        copy_str(out->note, sizeof out->note, "parse error: empty file");
        copy_str(out->signature, sizeof out->signature, out->file_name);
        return -1;
    }

    size_t first = skip_ws(data, len, 0);
    if (first >= len) {
        copy_str(out->parse_error, sizeof out->parse_error, "no content");
        copy_str(out->note, sizeof out->note, "parse error: no content");
        copy_str(out->signature, sizeof out->signature, out->file_name);
        return -1;
    }

    if (data[first] == '{') {
        size_t starts[HUB_PANIC_MAX_OBJECTS];
        size_t ends[HUB_PANIC_MAX_OBJECTS];
        size_t obj_count = 0;
        size_t idx = first;
        while (idx < len && obj_count < HUB_PANIC_MAX_OBJECTS) {
            idx = skip_ws(data, len, idx);
            if (idx >= len) break;
            if (data[idx] != '{') break;
            size_t end = 0;
            if (json_container_end(data, len, idx, '{', '}', &end) != 0) break;
            starts[obj_count] = idx;
            ends[obj_count] = end;
            obj_count++;
            idx = end;
        }
        if (obj_count == 0) {
            copy_str(out->parse_error, sizeof out->parse_error, "no JSON object found");
            copy_str(out->note, sizeof out->note, "parse error: no JSON object found");
            copy_str(out->signature, sizeof out->signature, out->file_name);
            return -1;
        }

        // Largest valid object is the report; the first different object is
        // treated as the NDJSON metadata header.
        size_t report_idx = 0;
        size_t best_len = 0;
        for (size_t i = 0; i < obj_count; i++) {
            size_t olen = ends[i] - starts[i];
            if (olen > best_len) {
                best_len = olen;
                report_idx = i;
            }
        }
        size_t header_idx = HUB_PANIC_MAX_OBJECTS;
        for (size_t i = 0; i < obj_count; i++) {
            if (i != report_idx) {
                header_idx = i;
                break;
            }
        }
        const char *report = data + starts[report_idx];
        size_t report_len = ends[report_idx] - starts[report_idx];
        const char *header = (header_idx < obj_count) ? data + starts[header_idx] : NULL;
        size_t header_len = (header_idx < obj_count) ? (ends[header_idx] - starts[header_idx]) : 0;

        parse_ips_text(data, len, out, header, header_len, report, report_len);
        out->parsed_ok = 1;
        out->parse_error[0] = '\0';
        return 0;
    }

    // Raw text panic log fallback.
    char *text = (char *)malloc(len + 1);
    if (!text) {
        copy_str(out->parse_error, sizeof out->parse_error, "out of memory");
        copy_str(out->note, sizeof out->note, "parse error: out of memory");
        return -1;
    }
    memcpy(text, data, len);
    text[len] = '\0';

    extract_xnu_from_text(text, out->xnu, sizeof out->xnu);

    char sig[HUB_PANIC_SIG_MAX];
    sig[0] = '\0';
    const char *panic_line = NULL;
    const char *p = text;
    while ((p = strstr(p, "panic(cpu")) != NULL) {
        panic_line = p;
        break;
    }
    if (panic_line) first_nonempty_line(panic_line, sig, sizeof sig);
    else first_nonempty_line(text, sig, sizeof sig);
    copy_str(out->signature, sizeof out->signature, sig);

    // A raw panic log has no exception object; classify against the whole text.
    classify(out, text, 1, NULL);
    out->parsed_ok = 1;
    free(text);
    return 0;
}

int hub_panic_parse_file(const char *path, hub_panic_entry_t *out) {
    if (!path || !out) return -1;
    memset(out, 0, sizeof *out);
    copy_str(out->file_path, sizeof out->file_path, path);
    copy_str(out->file_name, sizeof out->file_name, base_name(path));
    copy_str(out->kind, sizeof out->kind, "UNKNOWN");
    copy_str(out->cve, sizeof out->cve, "-");
    copy_str(out->bb, sizeof out->bb, "-");

    FILE *f = fopen(path, "rb");
    if (!f) {
        int e = errno;
        snprintf(out->parse_error, sizeof out->parse_error, "open failed: %s (%d)", strerror(e), e);
        snprintf(out->note, sizeof out->note, "parse error: %s", out->parse_error);
        copy_str(out->signature, sizeof out->signature, out->file_name);
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        int e = errno;
        fclose(f);
        snprintf(out->parse_error, sizeof out->parse_error, "seek failed: %s (%d)", strerror(e), e);
        snprintf(out->note, sizeof out->note, "parse error: %s", out->parse_error);
        copy_str(out->signature, sizeof out->signature, out->file_name);
        return -1;
    }
    long sz = ftell(f);
    if (sz < 0) sz = 0;
    if ((unsigned long)sz > HUB_PANIC_MAX_FILE_BYTES) {
        fclose(f);
        copy_str(out->parse_error, sizeof out->parse_error, "file too large");
        copy_str(out->note, sizeof out->note, "parse error: file too large");
        copy_str(out->signature, sizeof out->signature, out->file_name);
        return -1;
    }
    out->file_size = (size_t)sz;
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        copy_str(out->parse_error, sizeof out->parse_error, "out of memory");
        copy_str(out->note, sizeof out->note, "parse error: out of memory");
        return -1;
    }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';

    hub_panic_entry_t parsed;
    int rc = hub_panic_parse_buffer(buf, rd, path, &parsed);
    free(buf);
    parsed.file_size = (size_t)sz;
    copy_str(parsed.file_path, sizeof parsed.file_path, path);
    copy_str(parsed.file_name, sizeof parsed.file_name, base_name(path));
    *out = parsed;
    return rc;
}

int hub_panic_scan_dir(const char *dir, hub_panic_list_t *list) {
    if (!dir || !list) return -1;
    DIR *d = opendir(dir);
    if (!d) return -1;
    int added = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (list->count >= HUB_PANIC_MAX_ENTRIES) break;
        char path[HUB_PANIC_PATH_MAX];
        int n = snprintf(path, sizeof path, "%s/%s", dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof path) continue;
        struct stat st;
        if (stat(path, &st) != 0) continue;
        if (!S_ISREG(st.st_mode)) continue;
        if ((unsigned long)st.st_size > HUB_PANIC_MAX_FILE_BYTES) continue;
        hub_panic_entry_t e;
        int rc = hub_panic_parse_file(path, &e);
        list->entries[list->count++] = e;
        if (rc != 0 || !e.parsed_ok) list->parse_errors++;
        added++;
    }
    closedir(d);
    return added;
}

// --- JSON output ---

static int append_fmt(char *buf, size_t bufsz, size_t *pos, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static int append_fmt(char *buf, size_t bufsz, size_t *pos, const char *fmt, ...) {
    if (!buf || !pos || *pos >= bufsz) return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, bufsz - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= bufsz - *pos) return -1;
    *pos += (size_t)n;
    return 0;
}

static int append_json_escaped(char *buf, size_t bufsz, size_t *pos, const char *s) {
    if (append_fmt(buf, bufsz, pos, "\"") != 0) return -1;
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            int rc = 0;
            if (c == '"')       rc = append_fmt(buf, bufsz, pos, "\\\"");
            else if (c == '\\') rc = append_fmt(buf, bufsz, pos, "\\\\");
            else if (c == '\n') rc = append_fmt(buf, bufsz, pos, "\\n");
            else if (c == '\r') rc = append_fmt(buf, bufsz, pos, "\\r");
            else if (c == '\t') rc = append_fmt(buf, bufsz, pos, "\\t");
            else if (c < 0x20)  rc = append_fmt(buf, bufsz, pos, "\\u%04x", (unsigned)c);
            else                rc = append_fmt(buf, bufsz, pos, "%c", (char)c);
            if (rc != 0) return -1;
        }
    }
    return append_fmt(buf, bufsz, pos, "\"");
}

int hub_panic_format_entry_json(const hub_panic_entry_t *e, char *buf, size_t bufsz) {
    if (!e || !buf || bufsz == 0) return -1;
    size_t pos = 0;
    if (append_fmt(buf, bufsz, &pos, "{\"file\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->file_path) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"file_name\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->file_name) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"parsed_ok\": %s, \"parse_error\": ",
                   e->parsed_ok ? "true" : "false") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->parse_error) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"kind\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->kind) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"cve\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->cve) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"bb\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->bb) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"note\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->note) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"signature\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->signature) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"ios\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->ios) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"xnu\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->xnu) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"exception\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->exception) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"termination\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->termination) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"capture\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->capture) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"bug_type\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, e->bug_type) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ", \"size\": %zu}", e->file_size) != 0) return -1;
    return (int)pos;
}

int hub_panic_format_bundle_json(const hub_panic_list_t *list,
                                 const char *generated_utc,
                                 const char *scanned_note,
                                 char *buf, size_t bufsz) {
    if (!list || !buf || bufsz == 0) return -1;
    size_t pos = 0;
    if (append_fmt(buf, bufsz, &pos, "{\n  \"schema_version\": 1,\n  \"generated_utc\": ") != 0)
        return -1;
    if (append_json_escaped(buf, bufsz, &pos, generated_utc ? generated_utc : "") != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ",\n  \"scanned\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, scanned_note ? scanned_note : "") != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ",\n  \"count\": %zu,\n  \"parse_errors\": %zu,\n  \"entries\": [\n",
                   list->count, list->parse_errors) != 0) return -1;
    for (size_t i = 0; i < list->count; i++) {
        char entry[8192];
        int n = hub_panic_format_entry_json(&list->entries[i], entry, sizeof entry);
        if (n < 0) return -1;
        if (append_fmt(buf, bufsz, &pos, "    %s%s\n", entry,
                       (i + 1 < list->count) ? "," : "") != 0) return -1;
    }
    if (append_fmt(buf, bufsz, &pos, "  ]\n}\n") != 0) return -1;
    return (int)pos;
}

int hub_panic_export_bundle(const hub_panic_list_t *list,
                            const char *path,
                            const char *generated_utc,
                            const char *scanned_note) {
    if (!list || !path || !path[0]) return -1;
    const size_t cap = 256 * 1024;
    char *buf = (char *)malloc(cap);
    if (!buf) return -1;
    int n = hub_panic_format_bundle_json(list, generated_utc, scanned_note, buf, cap);
    if (n < 0) {
        free(buf);
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        free(buf);
        return -1;
    }
    size_t written = 0;
    while (written < (size_t)n) {
        ssize_t w = write(fd, buf + written, (size_t)n - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            free(buf);
            return -1;
        }
        written += (size_t)w;
    }
    (void)fsync(fd);
    (void)fchmod(fd, 0600);
    int crc = close(fd);
    free(buf);
    return crc == 0 ? 0 : -1;
}
