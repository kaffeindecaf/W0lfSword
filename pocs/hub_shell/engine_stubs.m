// engine_stubs.m — TweakExploit.h UI callbacks referenced by the engine
// (kexploit_opa334.m) but excluded from libw0lfengine (tweak-only file,
// ROADMAP L2.2). L6.1: real atomically-stored status / attempt / cycle state
// instead of no-ops, logged into TweakLog so every transition lands in hub.log,
// and pushed to the hub UI observer.
#include "TweakExploit.h"
#include "engine_stubs.h"
#include "utils/tweak_log.h"

#include <stdatomic.h>

static _Atomic int g_status = 0;
static _Atomic int g_attempt = 0;
static _Atomic int g_cycle = 0;
static hub_exploit_observer_fn g_observer = NULL;

const char *hub_exploit_status_name(int status) {
    switch (status) {
        case 0: return "idle";
        case 1: return "initializing";
        case 2: return "ready (escaped)";
        case 3: return "failed (attempts exhausted)";
        case 4: return "jailbroken helper mode";
        case 5: return "unsupported iOS";
        case 6: return "staged compat check failed";
        default: return "unknown";
    }
}

static void notify_observer(void) {
    hub_exploit_observer_fn fn = g_observer;
    if (fn) {
        fn(atomic_load_explicit(&g_status, __ATOMIC_RELAXED),
           atomic_load_explicit(&g_attempt, __ATOMIC_RELAXED),
           atomic_load_explicit(&g_cycle, __ATOMIC_RELAXED));
    }
}

void tweak_exploit_set_cycle(int c) {
    int old = atomic_exchange_explicit(&g_cycle, c, __ATOMIC_RELAXED);
    if (old != c) {
        TweakLog("[hub][ENGINE] cycle=%d status=%d attempt=%d",
                 c,
                 atomic_load_explicit(&g_status, __ATOMIC_RELAXED),
                 atomic_load_explicit(&g_attempt, __ATOMIC_RELAXED));
        notify_observer();
    }
}

void tweak_exploit_set_status(int s) {
    int old = atomic_exchange_explicit(&g_status, s, __ATOMIC_RELAXED);
    if (old != s) {
        TweakLog("[hub][ENGINE] status=%d (%s) attempt=%d cycle=%d",
                 s, hub_exploit_status_name(s),
                 atomic_load_explicit(&g_attempt, __ATOMIC_RELAXED),
                 atomic_load_explicit(&g_cycle, __ATOMIC_RELAXED));
        notify_observer();
    }
}

int tweak_exploit_status(void) {
    return atomic_load_explicit(&g_status, __ATOMIC_RELAXED);
}

int tweak_exploit_attempt(void) {
    return atomic_load_explicit(&g_attempt, __ATOMIC_RELAXED);
}

int tweak_exploit_cycle(void) {
    return atomic_load_explicit(&g_cycle, __ATOMIC_RELAXED);
}

void hub_exploit_set_attempt(int attempt) {
    int old = atomic_exchange_explicit(&g_attempt, attempt, __ATOMIC_RELAXED);
    if (old != attempt) {
        TweakLog("[hub][ENGINE] attempt=%d status=%d cycle=%d",
                 attempt,
                 atomic_load_explicit(&g_status, __ATOMIC_RELAXED),
                 atomic_load_explicit(&g_cycle, __ATOMIC_RELAXED));
        notify_observer();
    }
}

void hub_exploit_reset_state(void) {
    atomic_store_explicit(&g_status, 0, __ATOMIC_RELAXED);
    atomic_store_explicit(&g_attempt, 0, __ATOMIC_RELAXED);
    atomic_store_explicit(&g_cycle, 0, __ATOMIC_RELAXED);
    TweakLog("[hub][ENGINE] state reset: idle attempt=0 cycle=0");
    notify_observer();
}

void hub_exploit_set_observer(hub_exploit_observer_fn fn) {
    g_observer = fn;
}
