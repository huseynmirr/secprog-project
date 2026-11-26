#include "secmem.h"

#include <sodium.h>
#include <sys/resource.h>

void security_harden(void) {
    /* Core dumps can contain the master password, the derived key, or
     * decrypted vault entries if the process crashes while they're live
     * in memory. Disabling them is a one-line, zero-downside mitigation. */
    struct rlimit core_limit = { 0, 0 };
    setrlimit(RLIMIT_CORE, &core_limit); /* best-effort; ignore failure */

    /* Raise (don't lower) the locked-memory limit if we're allowed to, so
     * the sodium_mlock calls in secure_lock() below are less likely to
     * silently fail under a tight default (common in containers). */
    struct rlimit mem_limit;
    if (getrlimit(RLIMIT_MEMLOCK, &mem_limit) == 0) {
        rlim_t want = 1024 * 1024; /* 1 MiB is far more than this program needs */
        if (mem_limit.rlim_cur < want &&
            (mem_limit.rlim_max == RLIM_INFINITY || mem_limit.rlim_max >= want)) {
            mem_limit.rlim_cur = want;
            setrlimit(RLIMIT_MEMLOCK, &mem_limit); /* best-effort */
        }
    }
}

int secure_lock(void *buf, size_t len) {
    return sodium_mlock(buf, len); /* 0 on success, -1 if unsupported/denied */
}

void secure_unlock(void *buf, size_t len) {
    sodium_memzero(buf, len);
    sodium_munlock(buf, len); /* also memzeroes internally; harmless to repeat */
}
