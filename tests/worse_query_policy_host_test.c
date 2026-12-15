//
//  worse_query_policy_host_test.c
//  W0lfSword — host test for the worse_query policy decisions.
//
//  kexploit/worse_query_policy.c is the device-independent half of the
//  worse_query port (forcequitOS/worse_query, iOS 26–27.2): which flag set a
//  container query needs and what each return code means. The escape itself
//  needs a live device and an App Group entitlement, but these decisions are
//  what the port's callers (probe, hub app, tweak fallback) branch on, so they
//  are compiled here exactly as the engine compiles them.
//
//  Run: bash scripts/run_worse_query_policy_host_test.sh
//
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "kexploit/worse_query_policy.h"

static int g_checks = 0;
static int g_failures = 0;

static void check(bool ok, const char *what)
{
    g_checks++;
    if (ok) {
        printf("  ok   %s\n", what);
    } else {
        g_failures++;
        printf("  FAIL %s\n", what);
    }
}

int main(void)
{
    printf("worse_query policy host test\n\n");

    check(WORSE_QUERY_FLAGS_IOS26 == 0x0000000800000000ULL,
          "iOS 26 alt flag constant matches upstream worse_query");
    check(WORSE_QUERY_FLAGS_IOS27 == 0x0000008000000000ULL,
          "iOS 27 normal flag constant matches upstream worse_query");
    check(WORSE_QUERY_FLAGS_IOS26 != WORSE_QUERY_FLAGS_IOS27,
          "the two flag sets are distinct");

    check(worse_query_target_needs_alt_flags(
              "/var/mobile/Containers/Shared/AppGroup", 26),
          "iOS 26 + AppGroup path needs the alt flag");
    check(worse_query_target_needs_alt_flags(
              "/private/var/mobile/Containers/Shared/AppGroup/", 26),
          "the /private/var spelling still matches the AppGroup substring");
    check(!worse_query_target_needs_alt_flags(
              "/var/mobile/Containers/Shared/AppGroup", 27),
          "iOS 27 + AppGroup path uses the normal flag");
    check(!worse_query_target_needs_alt_flags(
              "/var/mobile/Containers/Data/Application", 26),
          "iOS 26 + non-AppGroup path uses the normal flag");
    check(!worse_query_target_needs_alt_flags(NULL, 26),
          "NULL target never needs the alt flag");

    check(worse_query_flags_for("/var/mobile/Containers/Shared/AppGroup", 26) ==
              WORSE_QUERY_FLAGS_IOS26,
          "flags_for picks the iOS 26 flag set for AppGroup on 26");
    check(worse_query_flags_for("/var/mobile/Containers/Shared/AppGroup", 27) ==
              WORSE_QUERY_FLAGS_IOS27,
          "flags_for picks the iOS 27 flag set for AppGroup on 27");
    check(worse_query_flags_for("/var/containers/Shared/SystemGroup", 27) ==
              WORSE_QUERY_FLAGS_IOS27,
          "flags_for picks the iOS 27 flag set for SystemGroup");

    check(strcmp(worse_query_error_text(WORSE_QUERY_OK), "ok") == 0,
          "OK maps to ok");
    check(strlen(worse_query_error_text(WORSE_QUERY_ERR_GROUP)) > 0,
          "group error has text");
    check(strlen(worse_query_error_text(WORSE_QUERY_ERR_SYMBOL)) > 0,
          "symbol error has text");
    check(strlen(worse_query_error_text(WORSE_QUERY_ERR_QUERY)) > 0,
          "query-create error has text");
    check(strlen(worse_query_error_text(WORSE_QUERY_ERR_SYMLINK)) > 0,
          "symlink error has text");
    check(strlen(worse_query_error_text(WORSE_QUERY_ERR_REJECTED)) > 0,
          "rejected error has text");
    check(strlen(worse_query_error_text(WORSE_QUERY_ERR_TOKEN)) > 0,
          "token error has text");
    check(strlen(worse_query_error_text(WORSE_QUERY_ERR_MISSING)) > 0,
          "missing-target error has text");
    check(strcmp(worse_query_error_text(WORSE_QUERY_ERR_GROUP),
                 worse_query_error_text(WORSE_QUERY_ERR_TOKEN)) != 0,
          "distinct errors have distinct text");
    check(strcmp(worse_query_error_text(-99), "unknown error") == 0,
          "unrecognised negative code falls back to unknown error");
    check(strcmp(worse_query_error_text(7), "extension handle") == 0,
          "non-negative code is described as a handle");

    printf("\nchecks=%d failures=%d\n", g_checks, g_failures);
    if (g_failures == 0) {
        printf("WORSE_QUERY_POLICY_HOST_TEST PASS\n");
        return 0;
    }
    printf("WORSE_QUERY_POLICY_HOST_TEST FAIL\n");
    return 1;
}
