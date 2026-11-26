#ifndef PWMAN_SECMEM_H
#define PWMAN_SECMEM_H

#include <stddef.h>

/* Secure memory handling (Checkpoint 3), completing the mitigations
 * listed in DESIGN.md's "vault in memory" threat row that Checkpoint 2
 * left as sodium_memzero-only.
 *
 * Call security_harden() once, at the very start of main(), before any
 * secret is read or derived. It:
 *   1. Disables core dumps for this process (setrlimit RLIMIT_CORE=0),
 *      so a crash can never write the master password, a derived key, or
 *      decrypted vault contents to a core file on disk.
 *   2. (best-effort, non-fatal if unsupported) raises RLIMIT_MEMLOCK so
 *      the sodium_mlock calls below are more likely to succeed instead
 *      of silently hitting the per-process locked-memory limit.
 *
 * Use secure_lock()/secure_unlock() to wrap every buffer that ever holds
 * a master password, a derived key, or decrypted vault plaintext:
 *   - secure_lock()   calls sodium_mlock(), which asks the OS to never
 *     swap that memory page to disk (so a master password can't end up
 *     sitting in a swap file long after the process exits).
 *   - secure_unlock() wipes the buffer with sodium_memzero() *and then*
 *     calls sodium_munlock() (sodium_munlock also zeroes before
 *     unlocking, but the explicit memzero keeps the "secret is wiped the
 *     moment we're done with it" property visible at the call site and
 *     independent of libsodium's internal behaviour).
 *
 * Both are best-effort: mlock can fail (e.g. RLIMIT_MEMLOCK exhausted,
 * or no permission in a constrained container), and failure is not
 * treated as fatal -- the buffer still gets sodium_memzero'd on unlock
 * either way, which is the mitigation that matters most. This mirrors
 * libsodium's own documented guidance that mlock is advisory. */

void security_harden(void);

int secure_lock(void *buf, size_t len);
void secure_unlock(void *buf, size_t len);

#endif
