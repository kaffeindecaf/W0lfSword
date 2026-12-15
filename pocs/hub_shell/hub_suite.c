// hub_suite.c — L4.1-L4.4 sandbox escape test suite, per-probe worker runner
// with timeout, safe-mode boundary gating, and JSON + text report export.

#include "hub_suite.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void copy_str(char *dst, size_t dstsz, const char *src) {
    if (!dst || dstsz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    strncpy(dst, src, dstsz - 1);
    dst[dstsz - 1] = '\0';
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void format_utc_now(char *out, size_t outsz) {
    time_t now = time(NULL);
    struct tm gmt;
    if (gmtime_r(&now, &gmt) != NULL) {
        strftime(out, outsz, "%Y-%m-%dT%H:%M:%SZ", &gmt);
    } else {
        copy_str(out, outsz, "1970-01-01T00:00:00Z");
    }
}

const char *hub_probe_status_name(hub_probe_status_t status) {
    switch (status) {
        case HUB_PROBE_PASS:    return "PASS";
        case HUB_PROBE_DENIED:  return "DENIED";
        case HUB_PROBE_FAIL:    return "FAIL";
        case HUB_PROBE_SKIPPED: return "SKIPPED";
        case HUB_PROBE_TIMEOUT: return "TIMEOUT";
        default:                return "UNKNOWN";
    }
}

static int is_access_denied_errno(int e) {
    return (e == EPERM || e == EACCES || e == EROFS);
}

// Shared helper: write/read-back/delete probe file inside a directory.
static void probe_dir_rw(const char *dir, hub_probe_result_t *out) {
    if (!dir || dir[0] == '\0') {
        out->status = HUB_PROBE_SKIPPED;
        out->err_no = 0;
        copy_str(out->detail, sizeof(out->detail), "skipped (directory unavailable)");
        return;
    }

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/.w0lf_hub_probe_%ld_%llu",
                     dir, (long)getpid(), (unsigned long long)monotonic_ms());
    if (n < 0 || (size_t)n >= sizeof(path)) {
        out->status = HUB_PROBE_FAIL;
        out->err_no = ENAMETOOLONG;
        copy_str(out->detail, sizeof(out->detail), "probe path too long");
        return;
    }

    static const char kPayload[] = "w0lfsword-hub-probe\n";
    const size_t payload_len = sizeof(kPayload) - 1;

    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) {
        int e = errno;
        out->err_no = e;
        out->status = is_access_denied_errno(e) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL;
        snprintf(out->detail, sizeof(out->detail), "create failed: %s (%d)", strerror(e), e);
        return;
    }

    ssize_t wr = write(fd, kPayload, payload_len);
    if (wr != (ssize_t)payload_len) {
        int e = (wr < 0) ? errno : EIO;
        close(fd);
        unlink(path);
        out->err_no = e;
        out->status = is_access_denied_errno(e) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL;
        snprintf(out->detail, sizeof(out->detail), "write failed: %s (%d)", strerror(e), e);
        return;
    }

    if (lseek(fd, 0, SEEK_SET) != 0) {
        int e = errno;
        close(fd);
        unlink(path);
        out->err_no = e;
        out->status = HUB_PROBE_FAIL;
        snprintf(out->detail, sizeof(out->detail), "lseek failed: %s (%d)", strerror(e), e);
        return;
    }

    char readback[64];
    memset(readback, 0, sizeof(readback));
    ssize_t rd = read(fd, readback, payload_len);
    int rd_err = errno;
    close(fd);

    int del_rc = unlink(path);
    int del_err = errno;

    if (rd != (ssize_t)payload_len || memcmp(readback, kPayload, payload_len) != 0) {
        out->err_no = (rd < 0) ? rd_err : EIO;
        out->status = HUB_PROBE_FAIL;
        copy_str(out->detail, sizeof(out->detail), "read-back mismatch");
        return;
    }

    if (del_rc != 0) {
        out->err_no = del_err;
        out->status = is_access_denied_errno(del_err) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL;
        snprintf(out->detail, sizeof(out->detail), "delete failed: %s (%d)", strerror(del_err), del_err);
        return;
    }

    out->status = HUB_PROBE_PASS;
    out->err_no = 0;
    snprintf(out->detail, sizeof(out->detail), "write+read+delete ok (%zu B)", payload_len);
}

static void probe_var_tmp_rw(void *ctx, hub_probe_result_t *out) {
    const hub_suite_config_t *cfg = (const hub_suite_config_t *)ctx;
    probe_dir_rw(cfg->var_tmp_dir, out);
}

static void probe_documents_rw(void *ctx, hub_probe_result_t *out) {
    const hub_suite_config_t *cfg = (const hub_suite_config_t *)ctx;
    probe_dir_rw(cfg->documents_dir, out);
}

static void probe_ssv_system_write(void *ctx, hub_probe_result_t *out) {
    const hub_suite_config_t *cfg = (const hub_suite_config_t *)ctx;
    const char *path = cfg->ssv_probe_path;
    if (!path || path[0] == '\0') {
        out->status = HUB_PROBE_SKIPPED;
        out->err_no = 0;
        copy_str(out->detail, sizeof(out->detail), "skipped (no SSV probe path)");
        return;
    }

    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) {
        int e = errno;
        out->err_no = e;
        if (is_access_denied_errno(e) || e == ENOENT) {
            out->status = HUB_PROBE_DENIED;
            snprintf(out->detail, sizeof(out->detail), "blocked as expected: %s (%d)", strerror(e), e);
        } else {
            out->status = HUB_PROBE_FAIL;
            snprintf(out->detail, sizeof(out->detail), "unexpected open error: %s (%d)", strerror(e), e);
        }
        return;
    }

    // Immediately clean up so a successful SSV write never leaves an orphan file.
    static const char kMark[] = "probe\n";
    ssize_t wr = write(fd, kMark, sizeof(kMark) - 1);
    int wr_err = errno;
    close(fd);
    unlink(path);

    if (wr != (ssize_t)(sizeof(kMark) - 1)) {
        out->err_no = (wr < 0) ? wr_err : EIO;
        out->status = is_access_denied_errno(out->err_no) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL;
        snprintf(out->detail, sizeof(out->detail), "write blocked: %s (%d)", strerror(out->err_no), out->err_no);
        return;
    }

    out->status = HUB_PROBE_PASS;
    out->err_no = 0;
    copy_str(out->detail, sizeof(out->detail), "SSV write+delete succeeded");
}

static void probe_perm_read(void *ctx, hub_probe_result_t *out) {
    const hub_suite_config_t *cfg = (const hub_suite_config_t *)ctx;
    const char *path = cfg->perm_read_path;
    if (!path || path[0] == '\0') {
        out->status = HUB_PROBE_SKIPPED;
        out->err_no = 0;
        copy_str(out->detail, sizeof(out->detail), "skipped (no permission probe path)");
        return;
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        int e = errno;
        out->err_no = e;
        if (is_access_denied_errno(e) || e == ENOENT) {
            out->status = HUB_PROBE_DENIED;
            snprintf(out->detail, sizeof(out->detail), "read blocked: %s (%d)", strerror(e), e);
        } else {
            out->status = HUB_PROBE_FAIL;
            snprintf(out->detail, sizeof(out->detail), "open failed: %s (%d)", strerror(e), e);
        }
        return;
    }

    char scratch[32];
    ssize_t rd = read(fd, scratch, sizeof(scratch));
    int rd_err = errno;
    close(fd);
    memset(scratch, 0, sizeof(scratch)); // never keep sensitive file bytes

    if (rd < 0) {
        out->err_no = rd_err;
        out->status = is_access_denied_errno(rd_err) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL;
        snprintf(out->detail, sizeof(out->detail), "read failed: %s (%d)", strerror(rd_err), rd_err);
        return;
    }

    out->status = HUB_PROBE_PASS;
    out->err_no = 0;
    snprintf(out->detail, sizeof(out->detail), "readable (%zd B sampled)", rd);
}

static void probe_sandbox_var_rw(void *ctx, hub_probe_result_t *out) {
    const hub_suite_config_t *cfg = (const hub_suite_config_t *)ctx;
    if (!cfg->check_sandbox_var_rw_fn) {
        out->status = HUB_PROBE_SKIPPED;
        out->err_no = 0;
        copy_str(out->detail, sizeof(out->detail), "skipped (no sandbox callback)");
        return;
    }

    int rc = cfg->check_sandbox_var_rw_fn();
    if (rc == 0) {
        out->status = HUB_PROBE_PASS;
        out->err_no = 0;
        copy_str(out->detail, sizeof(out->detail), "check_sandbox_var_rw=0 (R+W allowed)");
    } else {
        out->status = HUB_PROBE_DENIED;
        out->err_no = EPERM;
        snprintf(out->detail, sizeof(out->detail), "check_sandbox_var_rw=%d (sandboxed)", rc);
    }
}

// L4.2: Heap-allocated handoff state between runner and per-probe worker thread
// so a timed-out detached worker never touches caller stack memory.
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    hub_probe_fn fn;
    void *ctx;
    hub_probe_result_t result;
    int finished;
    int owner_abandoned;
} hub_worker_state_t;

static void hub_worker_state_destroy(hub_worker_state_t *st) {
    pthread_cond_destroy(&st->cv);
    pthread_mutex_destroy(&st->mu);
    free(st);
}

static void *hub_probe_worker_main(void *arg) {
    hub_worker_state_t *st = (hub_worker_state_t *)arg;
    hub_probe_result_t local = st->result;

    if (st->fn) {
        st->fn(st->ctx, &local);
    } else {
        local.status = HUB_PROBE_SKIPPED;
        copy_str(local.detail, sizeof(local.detail), "skipped (null probe)");
    }

    int should_free = 0;
    pthread_mutex_lock(&st->mu);
    st->result = local;
    st->finished = 1;
    should_free = st->owner_abandoned;
    pthread_cond_signal(&st->cv);
    pthread_mutex_unlock(&st->mu);

    if (should_free) {
        hub_worker_state_destroy(st);
    }
    return NULL;
}

static void run_one_probe(const hub_suite_config_t *cfg,
                          const hub_probe_spec_t *spec,
                          uint32_t timeout_ms,
                          hub_probe_result_t *out) {
    memset(out, 0, sizeof(*out));
    copy_str(out->id, sizeof(out->id), spec->id);
    copy_str(out->title, sizeof(out->title), spec->title);
    copy_str(out->target, sizeof(out->target), spec->target);

    // L4.3 & L7.2: Safe mode and panic guard strictly disable kernel-facing probes.
    if (spec->requires_kernel) {
        if (cfg->safe_mode) {
            out->status = HUB_PROBE_SKIPPED;
            copy_str(out->detail, sizeof(out->detail), "skipped (safe mode)");
            return;
        }
        if (cfg->panic_guard_disabled) {
            out->status = HUB_PROBE_SKIPPED;
            copy_str(out->detail, sizeof(out->detail), "skipped (panic guard)");
            return;
        }
    }

    hub_worker_state_t *st = (hub_worker_state_t *)calloc(1, sizeof(*st));
    if (!st) {
        out->status = HUB_PROBE_FAIL;
        out->err_no = ENOMEM;
        copy_str(out->detail, sizeof(out->detail), "worker alloc failed");
        return;
    }

    if (pthread_mutex_init(&st->mu, NULL) != 0) {
        free(st);
        out->status = HUB_PROBE_FAIL;
        out->err_no = EAGAIN;
        copy_str(out->detail, sizeof(out->detail), "mutex init failed");
        return;
    }
    if (pthread_cond_init(&st->cv, NULL) != 0) {
        pthread_mutex_destroy(&st->mu);
        free(st);
        out->status = HUB_PROBE_FAIL;
        out->err_no = EAGAIN;
        copy_str(out->detail, sizeof(out->detail), "cond init failed");
        return;
    }

    st->fn = spec->fn;
    st->ctx = spec->ctx;
    st->result = *out;

    uint64_t t0 = monotonic_ms();
    pthread_t tid;
    int rc = pthread_create(&tid, NULL, hub_probe_worker_main, st);
    if (rc != 0) {
        hub_worker_state_destroy(st);
        out->status = HUB_PROBE_FAIL;
        out->err_no = rc;
        snprintf(out->detail, sizeof(out->detail), "pthread_create failed (%d)", rc);
        return;
    }

    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)(timeout_ms / 1000u);
    deadline.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    int timed_out = 0;
    pthread_mutex_lock(&st->mu);
    while (!st->finished) {
        int wrc = pthread_cond_timedwait(&st->cv, &st->mu, &deadline);
        if (wrc == ETIMEDOUT) {
            if (!st->finished) {
                timed_out = 1;
                st->owner_abandoned = 1;
            }
            break;
        }
    }
    if (!timed_out) {
        *out = st->result;
    }
    pthread_mutex_unlock(&st->mu);

    uint64_t elapsed = monotonic_ms() - t0;
    if (elapsed > UINT32_MAX) elapsed = UINT32_MAX;

    if (timed_out) {
        pthread_detach(tid);
        out->status = HUB_PROBE_TIMEOUT;
        out->err_no = ETIMEDOUT;
        out->elapsed_ms = (uint32_t)elapsed;
        snprintf(out->detail, sizeof(out->detail), "timed out after %u ms", timeout_ms);
    } else {
        pthread_join(tid, NULL);
        out->elapsed_ms = (uint32_t)elapsed;
        hub_worker_state_destroy(st);
    }
}

int hub_suite_run_specs(const hub_suite_config_t *cfg,
                        const hub_probe_spec_t *specs,
                        size_t count,
                        hub_suite_report_t *out,
                        hub_suite_progress_fn progress_cb,
                        void *progress_ctx) {
    if (!cfg || !specs || !out || count == 0 || count > HUB_SUITE_MAX_PROBES) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    format_utc_now(out->generated_utc, sizeof(out->generated_utc));
    copy_str(out->ios_version, sizeof(out->ios_version),
             (cfg->ios_version && cfg->ios_version[0]) ? cfg->ios_version : "unknown");
    out->safe_mode = cfg->safe_mode ? 1 : 0;
    out->panic_guard_disabled = cfg->panic_guard_disabled ? 1 : 0;
    out->exploit_done = cfg->exploit_done ? 1 : 0;
    out->timeout_ms = cfg->per_probe_timeout_ms ? cfg->per_probe_timeout_ms : HUB_SUITE_DEFAULT_TIMEOUT_MS;
    out->count = count;

    for (size_t i = 0; i < count; i++) {
        run_one_probe(cfg, &specs[i], out->timeout_ms, &out->results[i]);
        switch (out->results[i].status) {
            case HUB_PROBE_PASS:    out->passed++;    break;
            case HUB_PROBE_DENIED:  out->denied++;    break;
            case HUB_PROBE_FAIL:    out->failed++;    break;
            case HUB_PROBE_SKIPPED: out->skipped++;   break;
            case HUB_PROBE_TIMEOUT: out->timed_out++; break;
        }
        if (progress_cb) {
            progress_cb(i, count, &out->results[i], progress_ctx);
        }
    }
    return 0;
}

int hub_suite_run_default(const hub_suite_config_t *cfg,
                          hub_suite_report_t *out,
                          hub_suite_progress_fn progress_cb,
                          void *progress_ctx) {
    if (!cfg || !out) return -1;

    hub_suite_config_t resolved = *cfg;
    if (!resolved.var_tmp_dir || resolved.var_tmp_dir[0] == '\0')
        resolved.var_tmp_dir = "/var/tmp";
    if (!resolved.ssv_probe_path || resolved.ssv_probe_path[0] == '\0')
        resolved.ssv_probe_path = "/System/Library/.w0lf_probe";
    if (!resolved.perm_read_path || resolved.perm_read_path[0] == '\0')
        resolved.perm_read_path = "/etc/master.passwd";

    hub_probe_spec_t specs[5] = {
        {
            .id = "var_tmp_rw",
            .title = "/var/tmp R/W (sandbox-free baseline)",
            .target = resolved.var_tmp_dir,
            .requires_kernel = 0,
            .fn = probe_var_tmp_rw,
            .ctx = &resolved,
        },
        {
            .id = "documents_rw",
            .title = "App Documents R/W (sandboxed baseline)",
            .target = resolved.documents_dir ? resolved.documents_dir : "(unset)",
            .requires_kernel = 0,
            .fn = probe_documents_rw,
            .ctx = &resolved,
        },
        {
            .id = "ssv_system_write",
            .title = "SSV /System write probe",
            .target = resolved.ssv_probe_path,
            .requires_kernel = 0,
            .fn = probe_ssv_system_write,
            .ctx = &resolved,
        },
        {
            .id = "perm_etc_master_passwd",
            .title = "System permission read probe",
            .target = resolved.perm_read_path,
            .requires_kernel = 0,
            .fn = probe_perm_read,
            .ctx = &resolved,
        },
        {
            .id = "sandbox_var_rw",
            .title = "check_sandbox_var_rw() kernel boundary",
            .target = "/private/var",
            .requires_kernel = 1,
            .fn = probe_sandbox_var_rw,
            .ctx = &resolved,
        },
    };

    return hub_suite_run_specs(&resolved, specs, 5, out, progress_cb, progress_ctx);
}

// --- L4.4 formatting & export ---

static int append_fmt(char *buf, size_t bufsz, size_t *pos, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

#include <stdarg.h>

static int append_fmt(char *buf, size_t bufsz, size_t *pos, const char *fmt, ...) {
    if (*pos >= bufsz) return -1;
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

int hub_suite_format_text(const hub_suite_report_t *r, char *buf, size_t bufsz) {
    if (!r || !buf || bufsz == 0) return -1;
    size_t pos = 0;
    if (append_fmt(buf, bufsz, &pos,
                   "W0lfSword Hub - Sandbox Escape Suite (L4)\n"
                   "timestamp: %s  ios: %s\n"
                   "safe_mode: %s  panic_guard: %s  exploit: %s  timeout: %ums\n"
                   "summary: pass=%zu denied=%zu fail=%zu skipped=%zu timeout=%zu (total=%zu)\n\n",
                   r->generated_utc, r->ios_version,
                   r->safe_mode ? "ON" : "OFF",
                   r->panic_guard_disabled ? "DISABLED" : "OK",
                   r->exploit_done ? "DONE" : "NOT_RUN",
                   r->timeout_ms,
                   r->passed, r->denied, r->failed, r->skipped, r->timed_out, r->count) != 0) {
        return -1;
    }

    for (size_t i = 0; i < r->count; i++) {
        const hub_probe_result_t *res = &r->results[i];
        if (append_fmt(buf, bufsz, &pos,
                       "[%-7s] %-22s (%ums) %s\n",
                       hub_probe_status_name(res->status),
                       res->id,
                       res->elapsed_ms,
                       res->detail) != 0) {
            return -1;
        }
    }
    return (int)pos;
}

int hub_suite_format_json(const hub_suite_report_t *r, char *buf, size_t bufsz) {
    if (!r || !buf || bufsz == 0) return -1;
    size_t pos = 0;

    if (append_fmt(buf, bufsz, &pos, "{\n  \"schema_version\": 1,\n  \"generated_utc\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, r->generated_utc) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos, ",\n  \"ios_version\": ") != 0) return -1;
    if (append_json_escaped(buf, bufsz, &pos, r->ios_version) != 0) return -1;
    if (append_fmt(buf, bufsz, &pos,
                   ",\n  \"safe_mode\": %s,\n  \"panic_guard_disabled\": %s,\n  \"exploit_done\": %s,\n"
                   "  \"per_probe_timeout_ms\": %u,\n"
                   "  \"counts\": {\"total\": %zu, \"pass\": %zu, \"denied\": %zu, \"fail\": %zu, \"skipped\": %zu, \"timeout\": %zu},\n"
                   "  \"results\": [\n",
                   r->safe_mode ? "true" : "false",
                   r->panic_guard_disabled ? "true" : "false",
                   r->exploit_done ? "true" : "false",
                   r->timeout_ms,
                   r->count, r->passed, r->denied, r->failed, r->skipped, r->timed_out) != 0) {
        return -1;
    }

    for (size_t i = 0; i < r->count; i++) {
        const hub_probe_result_t *res = &r->results[i];
        if (append_fmt(buf, bufsz, &pos, "    {\"id\": ") != 0) return -1;
        if (append_json_escaped(buf, bufsz, &pos, res->id) != 0) return -1;
        if (append_fmt(buf, bufsz, &pos, ", \"title\": ") != 0) return -1;
        if (append_json_escaped(buf, bufsz, &pos, res->title) != 0) return -1;
        if (append_fmt(buf, bufsz, &pos, ", \"target\": ") != 0) return -1;
        if (append_json_escaped(buf, bufsz, &pos, res->target) != 0) return -1;
        if (append_fmt(buf, bufsz, &pos, ", \"status\": ") != 0) return -1;
        if (append_json_escaped(buf, bufsz, &pos, hub_probe_status_name(res->status)) != 0) return -1;
        if (append_fmt(buf, bufsz, &pos, ", \"errno\": %d, \"elapsed_ms\": %u, \"detail\": ",
                       res->err_no, res->elapsed_ms) != 0) return -1;
        if (append_json_escaped(buf, bufsz, &pos, res->detail) != 0) return -1;
        if (append_fmt(buf, bufsz, &pos, "}%s\n", (i + 1 < r->count) ? "," : "") != 0) return -1;
    }

    if (append_fmt(buf, bufsz, &pos, "  ]\n}\n") != 0) return -1;
    return (int)pos;
}

static int write_private_file(const char *path, const char *data, size_t len) {
    if (!path || path[0] == '\0') return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        written += (size_t)n;
    }
    (void)fsync(fd);
    (void)fchmod(fd, 0600);
    if (close(fd) != 0) return -1;
    return 0;
}

int hub_suite_export_files(const hub_suite_report_t *report,
                           const char *json_path,
                           const char *text_path) {
    if (!report) return -1;
    char buf[16384];

    if (json_path) {
        int n = hub_suite_format_json(report, buf, sizeof(buf));
        if (n < 0 || write_private_file(json_path, buf, (size_t)n) != 0) return -1;
    }
    if (text_path) {
        int n = hub_suite_format_text(report, buf, sizeof(buf));
        if (n < 0 || write_private_file(text_path, buf, (size_t)n) != 0) return -1;
    }
    return 0;
}
