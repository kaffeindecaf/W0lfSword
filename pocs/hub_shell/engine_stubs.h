#ifndef W0LFSWORD_HUB_ENGINE_STUBS_H
#define W0LFSWORD_HUB_ENGINE_STUBS_H

// L6.1 — live state backing the TweakExploit.h UI callbacks referenced by the
// engine (kexploit_opa334.m calls tweak_exploit_set_cycle; the hub runner drives
// status/attempt itself through the helpers below).

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*hub_exploit_observer_fn)(int status, int attempt, int cycle);

void hub_exploit_set_observer(hub_exploit_observer_fn fn);
void hub_exploit_set_attempt(int attempt);
void hub_exploit_reset_state(void);
const char *hub_exploit_status_name(int status);

#ifdef __cplusplus
}
#endif

#endif /* W0LFSWORD_HUB_ENGINE_STUBS_H */
