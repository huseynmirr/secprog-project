#ifndef PWMAN_COMMON_H
#define PWMAN_COMMON_H

#include <stddef.h>

#define PWMAN_NAME_MAX     64
#define PWMAN_USER_MAX     64
#define PWMAN_PASS_MAX     128
#define PWMAN_NOTES_MAX    256
#define PWMAN_MAX_ENTRIES  256
#define PWMAN_MASTER_MAX   256

#define VAULT_PATH "vault.bin"

typedef struct {
    char name[PWMAN_NAME_MAX];
    char username[PWMAN_USER_MAX];
    char password[PWMAN_PASS_MAX];
    char notes[PWMAN_NOTES_MAX];
} Entry;

typedef struct {
    Entry entries[PWMAN_MAX_ENTRIES];
    size_t count;
} Vault;

#endif
