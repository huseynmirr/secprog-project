#ifndef PWMAN_TEST_COMMON_H
#define PWMAN_TEST_COMMON_H

#include <stdio.h>

/* Minimal zero-dependency test harness: no external framework needed for
 * a project this size, and it keeps `make test` from requiring anything
 * beyond what `make` already needs. */

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg) do { \
    g_tests_run++; \
    if (!(cond)) { \
        g_tests_failed++; \
        fprintf(stderr, "FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
    } \
} while (0)

#define TEST_SUMMARY_AND_EXIT() do { \
    fprintf(stderr, "\n%d/%d checks passed\n", g_tests_run - g_tests_failed, g_tests_run); \
    return g_tests_failed == 0 ? 0 : 1; \
} while (0)

#endif
