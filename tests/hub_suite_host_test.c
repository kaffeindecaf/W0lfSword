//
//  hub_suite_host_test.c
//  W0lfSword — host test for L4.1-L4.4: Hub sandbox-escape suite, per-probe
//  worker-thread runner with timeout, safe-mode flag gating, and JSON/text
//  report export. Compiles the real hub_suite.c + hub_guard.c that ship in
//  the iOS Hub app.
//
//  Run: bash scripts/run_hub_suite_host_test.sh
//
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "hub_guard.h"
#include "hub_suite.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(int ok, const char *what)
{
    g_checks++;
    if (ok) {
        printf("  ok   %s\n", what);
    } else {
        g_failures++;
        printf("  FAIL %s\n", what);
    }
}

static int g_sandbox_cb_calls = 0;
static int g_sandbox_cb_ret = 0;

static int fake_sandbox_var_rw(void)
{
    g_sandbox_cb_calls++;
    return g_sandbox_cb_ret;
}

typedef struct {
    size_t seen;
    size_t last_index;
    size_t last_total;
} progress_tracker_t;

static void track_progress(size_t index, size_t total,
                           const hub_probe_result_t *res,
                           void *ctx)
{
    progress_tracker_t *pt = (progress_tracker_t *)ctx;
    (void)res;
    pt->seen++;
    pt->last_index = index;
    pt->last_total = total;
}

static void fast_pass_probe(void *ctx, hub_probe_result_t *out)
{
    (void)ctx;
    out->status = HUB_PROBE_PASS;
    out->err_no = 0;
    snprintf(out->detail, sizeof(out->detail), "fast \"ok\" \\ line\n2");
}

static void slow_blocking_probe(void *ctx, hub_probe_result_t *out)
{
    (void)ctx;
    struct timespec ts = {0, 350000000L}; // 350 ms > 80 ms timeout
    nanosleep(&ts, NULL);
    out->status = HUB_PROBE_PASS;
    snprintf(out->detail, sizeof(out->detail), "finished late");
}

static void make_dir(const char *path, mode_t mode)
{
    if (mkdir(path, mode) != 0 && errno != EEXIST) {
        perror("mkdir");
        exit(2);
    }
}

static void write_file(const char *path, const char *content, mode_t mode)
{
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, mode);
    if (fd < 0) {
        perror("open");
        exit(2);
    }
    size_t len = strlen(content);
    if (write(fd, content, len) != (ssize_t)len) {
        perror("write");
        close(fd);
        exit(2);
    }
    close(fd);
    chmod(path, mode);
}

int main(void)
{
    char tmpl[] = "/tmp/w0lf_hub_suite_test_XXXXXX";
    char *root = mkdtemp(tmpl);
    if (!root) {
        perror("mkdtemp");
        return 2;
    }

    char support_dir[256], var_tmp[256], docs_dir[256], ro_dir[256];
    char ssv_path[512], readable_perm[512], unreadable_perm[512];
    snprintf(support_dir, sizeof(support_dir), "%s/support", root);
    snprintf(var_tmp, sizeof(var_tmp), "%s/var_tmp", root);
    snprintf(docs_dir, sizeof(docs_dir), "%s/docs", root);
    snprintf(ro_dir, sizeof(ro_dir), "%s/ro_sys", root);
    snprintf(ssv_path, sizeof(ssv_path), "%s/.w0lf_probe", ro_dir);
    snprintf(readable_perm, sizeof(readable_perm), "%s/passwd_ok", root);
    snprintf(unreadable_perm, sizeof(unreadable_perm), "%s/passwd_no", root);

    make_dir(support_dir, 0700);
    make_dir(var_tmp, 0700);
    make_dir(docs_dir, 0700);
    make_dir(ro_dir, 0555);
    write_file(readable_perm, "root:*:0:0::0:0:System Admin:/var/root:/bin/sh\n", 0600);
    write_file(unreadable_perm, "secret\n", 0000);

    // --- 1. L4.3 safe-mode flag in hub_guard ---
    check(hub_guard_init(support_dir) == 0, "hub_guard_init succeeds");
    check(hub_guard_is_safe_mode() == 0, "safe mode defaults OFF");
    check(hub_guard_kernel_allowed() == 1, "kernel allowed when guard OK and safe mode OFF");
    check(hub_guard_set_safe_mode(1) == 0, "hub_guard_set_safe_mode(1) writes flag");
    check(hub_guard_is_safe_mode() == 1, "safe mode reads ON after set");
    check(hub_guard_kernel_allowed() == 0, "kernel blocked when safe mode ON");
    check(hub_guard_set_safe_mode(0) == 0, "hub_guard_set_safe_mode(0) clears flag");
    check(hub_guard_is_safe_mode() == 0, "safe mode reads OFF after clear");
    check(hub_guard_kernel_allowed() == 1, "kernel allowed again after clear");

    // --- 2. L4.1 default 5-probe suite (normal mode, sandbox denied) ---
    g_sandbox_cb_calls = 0;
    g_sandbox_cb_ret = -1;
    hub_suite_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.var_tmp_dir = var_tmp;
    cfg.documents_dir = docs_dir;
    cfg.ssv_probe_path = ssv_path;
    cfg.perm_read_path = unreadable_perm;
    cfg.ios_version = "26.0.1";
    cfg.safe_mode = 0;
    cfg.panic_guard_disabled = 0;
    cfg.exploit_done = 0;
    cfg.per_probe_timeout_ms = 1000;
    cfg.check_sandbox_var_rw_fn = fake_sandbox_var_rw;

    hub_suite_report_t report;
    progress_tracker_t pt = {0, 0, 0};
    check(hub_suite_run_default(&cfg, &report, track_progress, &pt) == 0,
          "default suite returns 0");
    check(report.count == 5, "default suite runs 5 probes");
    check(pt.seen == 5 && pt.last_index == 4 && pt.last_total == 5,
          "progress callback fired once per probe in order");
    check(strcmp(report.results[0].id, "var_tmp_rw") == 0 &&
          report.results[0].status == HUB_PROBE_PASS,
          "probe 0 var_tmp_rw PASS");
    check(strcmp(report.results[1].id, "documents_rw") == 0 &&
          report.results[1].status == HUB_PROBE_PASS,
          "probe 1 documents_rw PASS");
    check(strcmp(report.results[2].id, "ssv_system_write") == 0 &&
          report.results[2].status == HUB_PROBE_DENIED,
          "probe 2 ssv_system_write DENIED on read-only dir");
    check(strcmp(report.results[3].id, "perm_etc_master_passwd") == 0 &&
          report.results[3].status == HUB_PROBE_DENIED,
          "probe 3 perm_etc_master_passwd DENIED when unreadable");
    check(strcmp(report.results[4].id, "sandbox_var_rw") == 0 &&
          report.results[4].status == HUB_PROBE_DENIED &&
          g_sandbox_cb_calls == 1,
          "probe 4 sandbox_var_rw invokes callback once and reports DENIED");
    check(report.passed == 2 && report.denied == 3 && report.failed == 0 &&
          report.skipped == 0 && report.timed_out == 0,
          "summary counts match 2 pass / 3 denied");

    // --- 3. L4.1 readable perm probe + sandbox_var_rw PASS ---
    g_sandbox_cb_calls = 0;
    g_sandbox_cb_ret = 0;
    cfg.perm_read_path = readable_perm;
    cfg.exploit_done = 1;
    check(hub_suite_run_default(&cfg, &report, NULL, NULL) == 0,
          "second suite run returns 0");
    check(report.results[3].status == HUB_PROBE_PASS &&
          strstr(report.results[3].detail, "root:") == NULL,
          "readable perm probe PASS without leaking file contents");
    check(report.results[4].status == HUB_PROBE_PASS && g_sandbox_cb_calls == 1,
          "sandbox_var_rw PASS when callback returns 0");

    // --- 4. L4.3 safe mode skips kernel-facing probe without invoking callback ---
    g_sandbox_cb_calls = 0;
    cfg.safe_mode = 1;
    check(hub_suite_run_default(&cfg, &report, NULL, NULL) == 0,
          "safe-mode suite returns 0");
    check(report.results[4].status == HUB_PROBE_SKIPPED &&
          strstr(report.results[4].detail, "safe mode") != NULL &&
          g_sandbox_cb_calls == 0,
          "safe mode skips sandbox_var_rw without calling callback");
    check(report.skipped == 1, "safe mode increments skipped count");

    // --- 5. L7.2 panic guard disabled skips kernel-facing probe too ---
    g_sandbox_cb_calls = 0;
    cfg.safe_mode = 0;
    cfg.panic_guard_disabled = 1;
    check(hub_suite_run_default(&cfg, &report, NULL, NULL) == 0,
          "panic-guard-disabled suite returns 0");
    check(report.results[4].status == HUB_PROBE_SKIPPED &&
          strstr(report.results[4].detail, "panic guard") != NULL &&
          g_sandbox_cb_calls == 0,
          "panic guard skips sandbox_var_rw without calling callback");

    // --- 6. L4.2 per-probe worker timeout does not hang subsequent probes ---
    hub_probe_spec_t custom[3] = {
        { "fast_1", "Fast probe 1", "/tmp/1", 0, fast_pass_probe, NULL },
        { "stuck_2", "Slow probe 2", "/tmp/2", 0, slow_blocking_probe, NULL },
        { "fast_3", "Fast probe 3", "/tmp/3", 0, fast_pass_probe, NULL },
    };
    cfg.safe_mode = 0;
    cfg.panic_guard_disabled = 0;
    cfg.per_probe_timeout_ms = 80;
    check(hub_suite_run_specs(&cfg, custom, 3, &report, NULL, NULL) == 0,
          "custom timeout suite completes");
    check(report.results[0].status == HUB_PROBE_PASS, "probe before stuck probe PASS");
    check(report.results[1].status == HUB_PROBE_TIMEOUT &&
          report.results[1].err_no == ETIMEDOUT,
          "stuck probe attributed as TIMEOUT");
    check(report.results[2].status == HUB_PROBE_PASS,
          "probe after stuck probe still runs and PASS");
    check(report.passed == 2 && report.timed_out == 1,
          "timeout summary counts match 2 pass / 1 timeout");

    // --- 7. L4.4 JSON + human-readable export + 0600 permissions + escaping ---
    char json_out[512], txt_out[512];
    snprintf(json_out, sizeof(json_out), "%s/hub_suite_report.json", support_dir);
    snprintf(txt_out, sizeof(txt_out), "%s/hub_suite_report.txt", support_dir);
    check(hub_suite_export_files(&report, json_out, txt_out) == 0,
          "hub_suite_export_files writes JSON and text");

    struct stat st_json, st_txt;
    check(stat(json_out, &st_json) == 0 && (st_json.st_mode & 0777) == 0600 && st_json.st_size > 100,
          "exported JSON exists with 0600 permissions");
    check(stat(txt_out, &st_txt) == 0 && (st_txt.st_mode & 0777) == 0600 && st_txt.st_size > 80,
          "exported text exists with 0600 permissions");

    char jbuf[16384];
    int jn = hub_suite_format_json(&report, jbuf, sizeof(jbuf));
    check(jn > 0 && strstr(jbuf, "fast \\\"ok\\\" \\\\ line\\n2") != NULL,
          "JSON formatter escapes quotes, backslashes, and newlines");
    check(strstr(jbuf, "\"status\": \"TIMEOUT\"") != NULL,
          "JSON includes TIMEOUT status row");

    // Let the detached 350 ms worker finish cleanly before process exit so ASan
    // sees zero still-reachable worker state.
    struct timespec drain = {0, 400000000L};
    nanosleep(&drain, NULL);

    // Clean up temp tree.
    chmod(ro_dir, 0700);
    chmod(unreadable_perm, 0600);
    unlink(json_out);
    unlink(txt_out);
    unlink(readable_perm);
    unlink(unreadable_perm);
    rmdir(ro_dir);
    rmdir(docs_dir);
    rmdir(var_tmp);
    rmdir(support_dir);
    rmdir(root);

    printf("checks=%d failures=%d\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("HUB_SUITE_HOST_TEST PASS\n");
        return 0;
    }
    return 1;
}
