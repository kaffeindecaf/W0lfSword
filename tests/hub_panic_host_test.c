//
//  hub_panic_host_test.c
//  W0lfSword — host test for L6.4: Hub app .ips crash/panic parser (hub_panic.c)
//  plus the L6.3 verbose log ring additions in hub_log.c.
//
//  Fixtures are synthetic (no device): kernel panic (DarkSword), SEP, MTE,
//  userspace (EXC_GUARD and a generic app crash), malformed NDJSON, multi-object
//  NDJSON (header + report + extra), raw text panic log, directory scan and
//  JSON bundle export. Then the 1024-line timestamped log viewer ring.
//
//  Run: bash scripts/run_hub_panic_host_test.sh
//
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hub_panic.h"
#include "hub_log.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(int ok, const char *what) {
    g_checks++;
    if (ok) {
        printf("  ok   %s\n", what);
    } else {
        g_failures++;
        printf("  FAIL %s\n", what);
    }
}

static int write_file(const char *path, const char *data) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t len = strlen(data);
    size_t wr = fwrite(data, 1, len, f);
    fclose(f);
    return wr == len ? 0 : -1;
}

static long read_file(const char *path, char *buf, size_t bufsz) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    size_t n = fread(buf, 1, bufsz - 1, f);
    fclose(f);
    buf[n] = '\0';
    return (long)n;
}

static const char *kKernelDarkSword =
    "{\"bug_type\":\"210\",\"timestamp\":\"2026-12-14 10:00:00.00 +0100\","
    "\"os_version\":\"iPhone OS 27.2 (24B119)\"}\n"
    "{\"bug_type\":\"210\",\"osVersion\":{\"version\":\"27.2\",\"build\":\"24B119\"},"
    "\"panicString\":\"panic(cpu 0 caller 0xfffffff007123456): cluster_read_ext: "
    "UPL_PHYS_CONTIG failure\\nDarwin Kernel Version 24.0.0: Mon Jan 1 2026\","
    "\"termination\":{\"reason\":\"kernel panic\"},"
    "\"captureTime\":\"2026-12-14 10:00:00.00 +0100\",\"usedImages\":[]}\n";

static const char *kSep =
    "{\"bug_type\":\"210\"}\n"
    "{\"panicString\":\"SEP Panic: :sks /sks selector 2 exhaustion 0x0006fea7\","
    "\"captureTime\":\"2026-12-14 10:01:00Z\"}\n";

static const char *kMte =
    "{\"bug_type\":\"210\"}\n"
    "{\"panicString\":\"tag check fault on address 0xfffffff000000000 (MTE)\"}\n";

static const char *kUserspace =
    "{\"bug_type\":\"309\",\"os_version\":\"iPhone OS 27.2 (24B119)\"}\n"
    "{\"bug_type\":\"309\",\"exception\":{\"type\":\"EXC_GUARD\",\"signal\":\"SIGKILL\"},"
    "\"termination\":{\"reason\":\"Namespace SIGNAL, Code 0x5\"},"
    "\"threads\":[{\"frames\":[{\"symbol\":\"0x4141414141414151\"}]}],"
    "\"captureTime\":\"2026-12-14 10:02:00Z\"}\n";

static const char *kUserspaceGeneric =
    "{\"bug_type\":\"309\"}\n"
    "{\"exception\":{\"type\":\"EXC_BAD_ACCESS\",\"signal\":\"SIGSEGV\"},"
    "\"termination\":{\"reason\":\"Segmentation fault\"},"
    "\"threads\":[{\"frames\":[{\"symbol\":\"-[Foo bar]\"}]}]}\n";

static const char *kMalformed =
    "{\"bug_type\":\"210\",\"panicString\":\"truncated without closing";

static const char *kMultiObject =
    "{\"bug_type\":\"210\",\"os_version\":\"iPhone OS 27.2 (24B119)\"}\n"
    "{\"panicString\":\"kernel panic in AppleJPEGDriver stale queue node\","
    "\"termination\":{\"reason\":\"kernel panic\"}}\n"
    "{\"tiny\":true}\n";

static const char *kRawPanic =
    "Darwin Kernel Version 24.0.0: Mon Jan 1 2026\n"
    "panic(cpu 1 caller 0xfffffff007abcde0): cluster_write_ext failed\n";

static void test_fixture(const char *dir, const char *name, const char *data,
                         const char *want_kind, const char *want_cve,
                         const char *want_bb) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    check(write_file(path, data) == 0, "fixture written");
    hub_panic_entry_t e;
    int rc = hub_panic_parse_file(path, &e);
    check(rc == 0 && e.parsed_ok == 1, "fixture parsed ok");
    check(strcmp(e.kind, want_kind) == 0, "fixture verdict kind matches");
    check(strcmp(e.cve, want_cve) == 0, "fixture CVE mapping matches");
    check(strcmp(e.bb, want_bb) == 0, "fixture BB mapping matches");
}

static void test_parsers(const char *dir) {
    char path[512];

    snprintf(path, sizeof path, "%s/kernel_darksword.ips", dir);
    check(write_file(path, kKernelDarkSword) == 0, "kernel darksword fixture written");
    hub_panic_entry_t e;
    check(hub_panic_parse_file(path, &e) == 0, "kernel darksword parses");
    check(e.parsed_ok == 1, "kernel darksword parsed_ok");
    check(strcmp(e.kind, "KERNEL") == 0, "kernel darksword -> KERNEL");
    check(strcmp(e.cve, "CVE-2025-43520") == 0, "kernel darksword -> CVE-2025-43520");
    check(strcmp(e.ios, "27.2 (24B119)") == 0, "kernel darksword ios version+build");
    check(strcmp(e.bug_type, "210") == 0, "kernel darksword bug_type");
    check(strstr(e.signature, "cluster_read_ext") != NULL ||
          strstr(e.signature, "panic(cpu") != NULL,
          "kernel darksword signature extracted");
    check(strstr(e.xnu, "Darwin Kernel Version") != NULL, "kernel darksword xnu string");
    check(e.file_size > 0, "kernel darksword file size recorded");

    test_fixture(dir, "sep.ips", kSep, "SEP", "-", "BB-036");
    test_fixture(dir, "mte.ips", kMte, "MTE", "-", "-");
    test_fixture(dir, "userspace.ips", kUserspace, "USERSPACE", "CVE-2026-28990", "BB-035");
    test_fixture(dir, "userspace_generic.ips", kUserspaceGeneric, "USERSPACE", "-", "-");

    // Verify exception metadata on the generic userspace crash.
    snprintf(path, sizeof path, "%s/userspace_generic.ips", dir);
    check(hub_panic_parse_file(path, &e) == 0, "userspace generic parses");
    check(strstr(e.exception, "EXC_BAD_ACCESS") != NULL, "userspace exception extracted");
    check(strstr(e.note, "app crash: EXC_BAD_ACCESS") != NULL, "userspace fallback note");

    // Malformed NDJSON: no crash, parse_error reported, kind UNKNOWN.
    snprintf(path, sizeof path, "%s/malformed.ips", dir);
    check(write_file(path, kMalformed) == 0, "malformed fixture written");
    check(hub_panic_parse_file(path, &e) == -1, "malformed returns -1");
    check(e.parsed_ok == 0, "malformed parsed_ok=0");
    check(strstr(e.parse_error, "no JSON object found") != NULL, "malformed parse_error text");
    check(strcmp(e.kind, "UNKNOWN") == 0, "malformed kind UNKNOWN");

    // Multi-object NDJSON: picks largest report and header metadata fallback.
    snprintf(path, sizeof path, "%s/multi.ips", dir);
    check(write_file(path, kMultiObject) == 0, "multi-object fixture written");
    check(hub_panic_parse_file(path, &e) == 0, "multi-object parses");
    check(strcmp(e.kind, "KERNEL") == 0, "multi-object largest report -> KERNEL");
    check(strcmp(e.cve, "CVE-2026-20687") == 0, "multi-object AppleJPEGDriver CVE");
    check(strcmp(e.bb, "BB-033") == 0, "multi-object AppleJPEGDriver BB");
    check(strcmp(e.bug_type, "210") == 0, "multi-object header bug_type fallback");
    check(strstr(e.ios, "27.2") != NULL, "multi-object header os_version fallback");

    // Raw text panic log fallback.
    snprintf(path, sizeof path, "%s/kernel.panic", dir);
    check(write_file(path, kRawPanic) == 0, "raw panic fixture written");
    check(hub_panic_parse_file(path, &e) == 0, "raw panic parses");
    check(strcmp(e.kind, "KERNEL") == 0, "raw panic -> KERNEL");
    check(strcmp(e.cve, "CVE-2025-43520") == 0, "raw panic DarkSword CVE");
    check(strstr(e.xnu, "Darwin Kernel Version") != NULL, "raw panic xnu string");
    check(strstr(e.signature, "panic(cpu") != NULL, "raw panic signature line");

    // ktriageinfo array form (some .ips reports carry panic text here).
    static const char *kTriage =
        "{\"bug_type\":\"210\"}\n"
        "{\"ktriageinfo\":[\"panic(cpu 0 caller 0xfffffff007111111): test\","
        "\"second triage line\"],\"termination\":{\"reason\":\"kernel panic\"}}\n";
    check(hub_panic_parse_buffer(kTriage, strlen(kTriage), "ktriage.ips", &e) == 0,
          "ktriageinfo array parses");
    check(strcmp(e.kind, "KERNEL") == 0, "ktriageinfo -> KERNEL");
    check(strstr(e.signature, "panic(cpu 0") != NULL, "ktriageinfo signature extracted");

    // Edge cases: empty buffer / no name.
    check(hub_panic_parse_buffer("", 0, NULL, &e) == -1, "empty buffer rejected");
    check(strcmp(e.kind, "UNKNOWN") == 0, "empty buffer kind UNKNOWN");
    check(hub_panic_parse_buffer("{\"x\":1}", 7, "tiny.ips", &e) == 0,
          "minimal valid object parses");
    check(strcmp(e.kind, "UNKNOWN") == 0, "minimal object -> UNKNOWN");
}

static void test_scan_and_bundle(const char *dir) {
    hub_panic_list_t list;
    memset(&list, 0, sizeof list);
    int added = hub_panic_scan_dir(dir, &list);
    check(added == 8, "scan_dir finds all 8 fixtures");
    check(list.count == 8, "scan_dir list count matches");
    check(list.parse_errors == 1, "scan_dir counts the malformed fixture");

    char buf[256 * 1024];
    int n = hub_panic_format_bundle_json(&list, "2026-12-14T10:00:00Z",
                                         "fixture-dir: added=8", buf, sizeof buf);
    check(n > 0, "bundle JSON formats");
    check(strstr(buf, "\"schema_version\": 1") != NULL, "bundle schema version");
    check(strstr(buf, "\"count\": 8") != NULL, "bundle count");
    check(strstr(buf, "\"parse_errors\": 1") != NULL, "bundle parse error count");
    check(strstr(buf, "\"kind\": \"KERNEL\"") != NULL, "bundle contains KERNEL entry");
    check(strstr(buf, "\"cve\": \"CVE-2025-43520\"") != NULL, "bundle contains DarkSword CVE");

    hub_panic_entry_t esc;
    memset(&esc, 0, sizeof esc);
    strcpy(esc.file_name, "esc.ips");
    strcpy(esc.kind, "UNKNOWN");
    strcpy(esc.cve, "-");
    strcpy(esc.bb, "-");
    strcpy(esc.signature, "quote\" and\nnewline");
    strcpy(esc.note, "back\\slash");
    char escBuf[2048];
    check(hub_panic_format_entry_json(&esc, escBuf, sizeof escBuf) > 0, "escaping entry formats");
    check(strstr(escBuf, "quote\\\" and\\nnewline") != NULL, "JSON escapes quote and newline");
    check(strstr(escBuf, "back\\\\slash") != NULL, "JSON escapes backslash");

    char outPath[512];
    snprintf(outPath, sizeof outPath, "%s/../hub-crash-report.json", dir);
    check(hub_panic_export_bundle(&list, outPath, "2026-12-14T10:00:00Z",
                                  "fixture-dir: added=8") == 0,
          "bundle export writes file");
    char readBuf[1024];
    long rn = read_file(outPath, readBuf, sizeof readBuf);
    check(rn > 0 && strstr(readBuf, "\"entries\"") != NULL, "exported bundle readable");
    unlink(outPath);

    check(hub_panic_format_bundle_json(&list, "x", "y", buf, 32) == -1,
          "bundle formatting refuses tiny buffer");
    check(hub_panic_format_entry_json(&list.entries[0], buf, 16) == -1,
          "entry formatting refuses tiny buffer");
}

static void test_log_view_ring(const char *dir) {
    hub_log_reset();
    hub_log_hook_sink("alpha");
    hub_log_hook_sink("error: boom");
    check(hub_log_view_count() == 2, "verbose ring stores hook lines");
    check(hub_log_view_total() == 2, "verbose ring counts total");
    check(hub_log_view_overwritten() == 0, "verbose ring no overwrite yet");
    char line[1024];
    check(hub_log_view_line_copy(0, line, sizeof line) == 0, "verbose ring copy line 0");
    check(line[0] == '[' && strstr(line, "] alpha") != NULL,
          "verbose ring line is timestamped and contains alpha");
    check(hub_log_view_line_copy(-1, line, sizeof line) == -1, "verbose ring negative index refused");
    check(hub_log_view_line_copy(2, line, sizeof line) == -1, "verbose ring past end refused");

    char msg[64];
    for (int i = 0; i < HUB_LOG_VIEW_LINES + 5; i++) {
        snprintf(msg, sizeof msg, "view-%d", i);
        hub_log_hook_sink(msg);
    }
    check(hub_log_view_count() == HUB_LOG_VIEW_LINES, "verbose ring caps at 1024 lines");
    check(hub_log_view_total() == (unsigned long)(2 + HUB_LOG_VIEW_LINES + 5),
          "verbose ring total counts every line");
    check(hub_log_view_overwritten() == 7, "verbose ring counts overwritten lines");
    check(hub_log_view_line_copy(0, line, sizeof line) == 0, "verbose ring wrapped oldest copy");
    check(strstr(line, "view-5") != NULL, "verbose ring oldest survivor is view-5");

    hub_log_view_snapshot_t *snapshot = malloc(sizeof *snapshot);
    check(snapshot != NULL, "allocate verbose snapshot");
    if (snapshot) {
        hub_log_view_snapshot(snapshot);
        check(snapshot->count == HUB_LOG_VIEW_LINES &&
              snapshot->total == HUB_LOG_VIEW_LINES + 7 &&
              snapshot->overwritten == 7 &&
              snapshot->truncated == 0, "snapshot copies counters together");
        int ordered = 1;
        for (int i = 0; i < snapshot->count; i++) {
            snprintf(msg, sizeof msg, "] view-%d", i + 5);
            const char *entry = strchr(snapshot->lines[i], ']');
            if (!entry || strcmp(entry, msg) != 0) {
                ordered = 0;
                break;
            }
        }
        check(ordered, "snapshot copies both wrapped segments oldest-first");
        hub_log_view_append("after snapshot");
        check(snapshot->total == HUB_LOG_VIEW_LINES + 7 &&
              strstr(snapshot->lines[0], "] view-5") != NULL,
              "snapshot stays stable when a live entry overwrites the ring");
        free(snapshot);
    }

    char path[512];
    snprintf(path, sizeof path, "%s/hub-view.log", dir);
    check(hub_log_view_export(path) == 0, "verbose ring export succeeds");
    char readBuf[4096];
    long rn = read_file(path, readBuf, sizeof readBuf);
    check(rn > 0 && strstr(readBuf, "# W0lfSword Hub verbose log -") != NULL,
          "verbose export header present");
    check(strstr(readBuf, "] view-6\n") != NULL && strstr(readBuf, "] view-5\n") == NULL,
          "verbose export starts at oldest survivor");
    unlink(path);
    hub_log_reset();
}

int main(void) {
    printf("L6.4/L6.3 host test - hub_panic parser + verbose log ring\n\n");

    char root[512];
    const char *tmp = getenv("TMPDIR");
    snprintf(root, sizeof root, "%.400s/hub_panic_test.XXXXXX", (tmp && tmp[0]) ? tmp : "/tmp");
    if (!mkdtemp(root)) {
        printf("  FAIL could not create scratch dir under %s\n", root);
        printf("\nchecks=1 failures=1\nHUB_PANIC_HOST_TEST FAIL\n");
        return 1;
    }
    char dir[1024];
    snprintf(dir, sizeof dir, "%s/fixtures", root);
    if (mkdir(dir, 0700) != 0) {
        printf("  FAIL could not create fixture dir\n");
        printf("\nchecks=1 failures=1\nHUB_PANIC_HOST_TEST FAIL\n");
        rmdir(root);
        return 1;
    }

    test_parsers(dir);
    test_scan_and_bundle(dir);
    test_log_view_ring(dir);

    static const char *files[] = {
        "kernel_darksword.ips", "sep.ips", "mte.ips", "userspace.ips",
        "userspace_generic.ips", "malformed.ips", "multi.ips", "kernel.panic", NULL
    };
    for (int i = 0; files[i]; i++) {
        char p[1024];
        snprintf(p, sizeof p, "%.800s/%s", dir, files[i]);
        unlink(p);
    }
    rmdir(dir);
    rmdir(root);

    printf("\nchecks=%d failures=%d\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("HUB_PANIC_HOST_TEST PASS\n");
        return 0;
    }
    printf("HUB_PANIC_HOST_TEST FAIL\n");
    return 1;
}
