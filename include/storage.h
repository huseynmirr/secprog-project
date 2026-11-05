#ifndef PWMAN_STORAGE_H
#define PWMAN_STORAGE_H

#include "common.h"
#include "crypto.h"

#define VAULT_MAGIC "PWV1"
#define VAULT_MAGIC_LEN 4

/* Opens the vault at `path`, deriving the key from `password` using the
 * salt/kdf params stored in the file, then decrypting and parsing it.
 *
 * Returns 0 on success (vault unlocked -- auth succeeded), -1 on any
 * failure: missing file, corrupt header, OR wrong password. These last
 * two are intentionally reported with the same generic message by the
 * caller, since telling them apart would help an attacker. */
int vault_open(const char *path, const char *password, Vault *out_vault);

/* Creates a brand-new vault at `path` protected by `password`, failing if
 * a file already exists there. Returns 0 on success, -1 on failure. */
int vault_create(const char *path, const char *password);

/* Re-encrypts `vault` under `password` (same salt/key as derived during
 * vault_open, or a freshly-generated one if `new_salt` is non-NULL -- used
 * by the `passwd` command to rotate the master password) and atomically
 * replaces the file at `path`. Returns 0 on success, -1 on failure. */
int vault_save(const char *path, const char *password, const Vault *vault);

/* Changes the master password: verifies `old_password` unlocks the vault,
 * then re-encrypts the same entries under a freshly generated salt and
 * `new_password`. Returns 0 on success, -1 if `old_password` is wrong or
 * any I/O step fails. */
int vault_change_password(const char *path, const char *old_password,
                           const char *new_password);

#endif
