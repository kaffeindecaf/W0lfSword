#ifndef W0LFSWORD_HUB_SUITE_H
#define W0LFSWORD_HUB_SUITE_H

// L4.1-L4.4 — Sandbox escape & boundary test suite for W0lfSword Hub.
// Pure C so the exact same code compiled into the iOS app is tested on Linux.

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HUB_SUITE_MAX_PROBES    16
#define HUB_SUITE_DEFAULT_TIMEOUT_MS 2000u

typedef enum {
    HUB_PROBE_PASS    = 0, // access succeeded / expected baseline passed
    HUB_PROBE_DENIED  = 1, // blocked by sandbox, SSV, or permissions
    HUB_PROBE_FAIL    = 2, // unexpected I/O error or verification mismatch
    HUB_PROBE_SKIPPED = 3, // skipped (safe mode, panic guard, or missing prereq)
    HUB_PROBE_TIMEOUT = 4, // exceeded per-probe timeout budget (L4.2)
} hub_probe_status_t;

typedef struct {
    char id[48];
    char title[80];
    char target[256];
    hub_probe_status_t status;
    int err_no;
    uint32_t elapsed_ms;
    char detail[192];
} hub_probe_result_t;

// Function signature for an individual probe executed on a worker thread.
// Must fill out->status, out->err_no, and out->detail (id/title/target are
// pre-populated by the runner).
typedef void (*hub_probe_fn)(void *ctx, hub_probe_result_t *out);

typedef struct {
    const char *id;
    const char *title;
    const char *target;
    int requires_kernel; // 1 => skipped automatically in safe mode or panic guard
    hub_probe_fn fn;
    void *ctx;
} hub_probe_spec_t;

typedef struct {
    const char *var_tmp_dir;       // default: "/var/tmp"
    const char *documents_dir;     // app Documents directory
    const char *ssv_probe_path;    // default: "/System/Library/.w0lf_probe"
    const char *perm_read_path;    // default: "/etc/master.passwd"
    const char *ios_version;       // informational metadata for export
    int safe_mode;                 // L4.3: 1 disables kernel/sandbox-check probes
    int panic_guard_disabled;      // L7.2: 1 disables kernel/sandbox-check probes
    int exploit_done;              // 1 if kernel exploit has completed
    uint32_t per_probe_timeout_ms; // L4.2: 0 => HUB_SUITE_DEFAULT_TIMEOUT_MS
    int (*check_sandbox_var_rw_fn)(void); // optional engine callback (0=rw, -1=denied)
} hub_suite_config_t;

typedef struct {
    char generated_utc[32];
    char ios_version[32];
    int safe_mode;
    int panic_guard_disabled;
    int exploit_done;
    uint32_t timeout_ms;
    size_t count;
    size_t passed;
    size_t denied;
    size_t failed;
    size_t skipped;
    size_t timed_out;
    hub_probe_result_t results[HUB_SUITE_MAX_PROBES];
} hub_suite_report_t;

typedef void (*hub_suite_progress_fn)(size_t index, size_t total,
                                      const hub_probe_result_t *result,
                                      void *user_ctx);

const char *hub_probe_status_name(hub_probe_status_t status);

// L4.1 + L4.2: Run the default 5-probe sandbox-escape boundary suite
// sequentially, each probe isolated in its own worker thread with a per-probe
// timeout. Returns 0 on completion, -1 on invalid arguments.
int hub_suite_run_default(const hub_suite_config_t *cfg,
                          hub_suite_report_t *out,
                          hub_suite_progress_fn progress_cb,
                          void *progress_ctx);

// L4.2: Generic worker-thread runner with per-probe timeout (also used by host
// tests to inject custom slow/blocking probes).
int hub_suite_run_specs(const hub_suite_config_t *cfg,
                        const hub_probe_spec_t *specs,
                        size_t count,
                        hub_suite_report_t *out,
                        hub_suite_progress_fn progress_cb,
                        void *progress_ctx);

// L4.4: Render human-readable summary into buf (NUL-terminated).
// Returns bytes written (excluding NUL), or -1 on error.
int hub_suite_format_text(const hub_suite_report_t *report, char *buf, size_t bufsz);

// L4.4: Render valid JSON report into buf (NUL-terminated).
// Returns bytes written (excluding NUL), or -1 on error/truncation.
int hub_suite_format_json(const hub_suite_report_t *report, char *buf, size_t bufsz);

// L4.4: Export both JSON and text reports to disk (0600, fsync'd).
// Either path may be NULL to skip that format. Returns 0 on success, -1 on error.
int hub_suite_export_files(const hub_suite_report_t *report,
                           const char *json_path,
                           const char *text_path);

#ifdef __cplusplus
}
#endif

#endif /* W0LFSWORD_HUB_SUITE_H */
