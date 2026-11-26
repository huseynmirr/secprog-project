#include "common.h"
#include "crypto.h"
#include "pwlog.h"
#include "secmem.h"
#include "storage.h"
#include "term.h"
#include "validate.h"

#include <stdio.h>
#include <string.h>

/* Generic, internals-free error messages (Checkpoint 3): every
 * user-facing failure message below is deliberately generic -- it never
 * includes errno, a file path, or any other implementation detail that
 * could help an attacker fingerprint the system or distinguish *why*
 * something failed (e.g. "wrong password" vs "vault file corrupt" vs
 * "vault file not owned by you" are all reported identically to the
 * user as "could not unlock vault"). The *specific* reason is recorded
 * in the structured log instead (pwlog.h), which only the vault's owner
 * can read (0600, same as the vault). See REPORT.md, Security Analysis. */
#define ERR_UNLOCK "Could not unlock vault (wrong master password, vault missing, or vault inaccessible)."
#define ERR_SAVE   "Could not save vault."

static void strip_control_chars(char *s) {
    /* Defense in depth beneath validate_field(): by the time this runs,
     * validate_field() has already rejected any field containing a
     * control character, so this is a second, independent pass that
     * neutralizes rather than merely detects. Kept intentionally even
     * though it should now be unreachable, in case a future code path
     * calls strip_control_chars() without having gone through
     * validate_field() first. */
    for (char *p = s; *p; p++) {
        if ((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7F) {
            *p = ' ';
        }
    }
}

/* Validates a field, printing a generic rejection message (naming the
 * field but never echoing the rejected value itself -- see validate.h)
 * and logging the rejection. Returns 0 if valid, -1 otherwise. */
static int check_field(const char *field_label, const char *value,
                        size_t max_len, int allow_empty) {
    const char *reason = NULL;
    if (validate_field(value, max_len, allow_empty, &reason) != 0) {
        fprintf(stderr, "%s %s.\n", field_label, reason);
        log_event("VALIDATION_REJECTED", field_label);
        return -1;
    }
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s init                 Create a new vault\n"
        "  %s add <name>            Add an entry\n"
        "  %s get <name>            Show one entry (including its password)\n"
        "  %s list                  List entry names only\n"
        "  %s remove <name>         Delete an entry\n"
        "  %s passwd                Change the master password\n",
        prog, prog, prog, prog, prog, prog);
}

static int prompt_master_password(char *out, size_t out_size) {
    return read_hidden_line(out, out_size, "Master password: ");
}

static int cmd_init(void) {
    char pw1[PWMAN_MASTER_MAX], pw2[PWMAN_MASTER_MAX];
    secure_lock(pw1, sizeof(pw1));
    secure_lock(pw2, sizeof(pw2));

    if (read_hidden_line(pw1, sizeof(pw1), "New master password: ") != 0) goto fail;
    if (read_hidden_line(pw2, sizeof(pw2), "Confirm master password: ") != 0) goto fail;

    if (strcmp(pw1, pw2) != 0) {
        fprintf(stderr, "Passwords did not match.\n");
        goto fail;
    }
    if (check_field("Master password", pw1, PWMAN_MASTER_MAX, /*allow_empty=*/0) != 0) {
        goto fail;
    }

    int rc = vault_create(VAULT_PATH, pw1);
    secure_unlock(pw1, sizeof(pw1));
    secure_unlock(pw2, sizeof(pw2));

    if (rc != 0) {
        fprintf(stderr, "Could not create vault (it may already exist, or the path may be inaccessible).\n");
        return 1;
    }
    printf("Vault created at %s\n", VAULT_PATH);
    return 0;

fail:
    secure_unlock(pw1, sizeof(pw1));
    secure_unlock(pw2, sizeof(pw2));
    return 1;
}

static int cmd_add(const char *name) {
    if (check_field("Entry name", name, PWMAN_NAME_MAX, /*allow_empty=*/0) != 0) return 1;

    char master[PWMAN_MASTER_MAX];
    secure_lock(master, sizeof(master));
    if (prompt_master_password(master, sizeof(master)) != 0) {
        secure_unlock(master, sizeof(master));
        return 1;
    }

    Vault vault;
    secure_lock(&vault, sizeof(vault));
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, ERR_UNLOCK "\n");
        secure_unlock(master, sizeof(master));
        secure_unlock(&vault, sizeof(vault));
        return 1;
    }

    for (size_t i = 0; i < vault.count; i++) {
        if (strcmp(vault.entries[i].name, name) == 0) {
            fprintf(stderr, "An entry with that name already exists.\n");
            secure_unlock(master, sizeof(master));
            secure_unlock(&vault, sizeof(vault));
            return 1;
        }
    }
    if (vault.count >= PWMAN_MAX_ENTRIES) {
        fprintf(stderr, "Vault is full.\n");
        secure_unlock(master, sizeof(master));
        secure_unlock(&vault, sizeof(vault));
        return 1;
    }

    Entry *e = &vault.entries[vault.count];
    snprintf(e->name, PWMAN_NAME_MAX, "%s", name);
    strip_control_chars(e->name);

    if (read_line(e->username, PWMAN_USER_MAX, "Username: ") != 0) goto fail_vault;
    if (check_field("Username", e->username, PWMAN_USER_MAX, /*allow_empty=*/1) != 0) goto fail_vault;
    strip_control_chars(e->username);

    if (read_hidden_line(e->password, PWMAN_PASS_MAX, "Entry password: ") != 0) goto fail_vault;
    if (check_field("Entry password", e->password, PWMAN_PASS_MAX, /*allow_empty=*/0) != 0) goto fail_vault;
    strip_control_chars(e->password);

    if (read_line(e->notes, PWMAN_NOTES_MAX, "Notes (optional): ") != 0) goto fail_vault;
    if (check_field("Notes", e->notes, PWMAN_NOTES_MAX, /*allow_empty=*/1) != 0) goto fail_vault;
    strip_control_chars(e->notes);

    vault.count++;

    {
        int rc = vault_save(VAULT_PATH, master, &vault);
        secure_unlock(master, sizeof(master));
        secure_unlock(&vault, sizeof(vault));

        if (rc != 0) {
            fprintf(stderr, ERR_SAVE "\n");
            return 1;
        }
    }
    printf("Added '%s'.\n", name);
    return 0;

fail_vault:
    secure_unlock(master, sizeof(master));
    secure_unlock(&vault, sizeof(vault));
    return 1;
}

static int cmd_get(const char *name) {
    if (check_field("Entry name", name, PWMAN_NAME_MAX, /*allow_empty=*/0) != 0) return 1;

    char master[PWMAN_MASTER_MAX];
    secure_lock(master, sizeof(master));
    if (prompt_master_password(master, sizeof(master)) != 0) {
        secure_unlock(master, sizeof(master));
        return 1;
    }

    Vault vault;
    secure_lock(&vault, sizeof(vault));
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, ERR_UNLOCK "\n");
        secure_unlock(master, sizeof(master));
        secure_unlock(&vault, sizeof(vault));
        return 1;
    }
    secure_unlock(master, sizeof(master));

    for (size_t i = 0; i < vault.count; i++) {
        if (strcmp(vault.entries[i].name, name) == 0) {
            Entry *e = &vault.entries[i];
            printf("Name:     %s\n", e->name);
            printf("Username: %s\n", e->username);
            printf("Password: %s\n", e->password); /* explicit request -- this is the point of `get` */
            printf("Notes:    %s\n", e->notes);
            secure_unlock(&vault, sizeof(vault));
            return 0;
        }
    }
    fprintf(stderr, "No entry with that name.\n");
    secure_unlock(&vault, sizeof(vault));
    return 1;
}

static int cmd_list(void) {
    char master[PWMAN_MASTER_MAX];
    secure_lock(master, sizeof(master));
    if (prompt_master_password(master, sizeof(master)) != 0) {
        secure_unlock(master, sizeof(master));
        return 1;
    }

    Vault vault;
    secure_lock(&vault, sizeof(vault));
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, ERR_UNLOCK "\n");
        secure_unlock(master, sizeof(master));
        secure_unlock(&vault, sizeof(vault));
        return 1;
    }
    secure_unlock(master, sizeof(master));

    if (vault.count == 0) {
        printf("(vault is empty)\n");
    }
    for (size_t i = 0; i < vault.count; i++) {
        printf("%s\n", vault.entries[i].name); /* names only -- never passwords */
    }
    secure_unlock(&vault, sizeof(vault));
    return 0;
}

static int cmd_remove(const char *name) {
    if (check_field("Entry name", name, PWMAN_NAME_MAX, /*allow_empty=*/0) != 0) return 1;

    char master[PWMAN_MASTER_MAX];
    secure_lock(master, sizeof(master));
    if (prompt_master_password(master, sizeof(master)) != 0) {
        secure_unlock(master, sizeof(master));
        return 1;
    }

    Vault vault;
    secure_lock(&vault, sizeof(vault));
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, ERR_UNLOCK "\n");
        secure_unlock(master, sizeof(master));
        secure_unlock(&vault, sizeof(vault));
        return 1;
    }

    size_t found = (size_t)-1;
    for (size_t i = 0; i < vault.count; i++) {
        if (strcmp(vault.entries[i].name, name) == 0) {
            found = i;
            break;
        }
    }
    if (found == (size_t)-1) {
        fprintf(stderr, "No entry with that name.\n");
        secure_unlock(master, sizeof(master));
        secure_unlock(&vault, sizeof(vault));
        return 1;
    }

    for (size_t i = found; i + 1 < vault.count; i++) {
        vault.entries[i] = vault.entries[i + 1];
    }
    vault.count--;

    int rc = vault_save(VAULT_PATH, master, &vault);
    secure_unlock(master, sizeof(master));
    secure_unlock(&vault, sizeof(vault));

    if (rc != 0) {
        fprintf(stderr, ERR_SAVE "\n");
        return 1;
    }
    printf("Removed '%s'.\n", name);
    return 0;
}

static int cmd_passwd(void) {
    char old_pw[PWMAN_MASTER_MAX], new_pw1[PWMAN_MASTER_MAX], new_pw2[PWMAN_MASTER_MAX];
    secure_lock(old_pw, sizeof(old_pw));
    secure_lock(new_pw1, sizeof(new_pw1));
    secure_lock(new_pw2, sizeof(new_pw2));

    if (read_hidden_line(old_pw, sizeof(old_pw), "Current master password: ") != 0) goto fail;
    if (read_hidden_line(new_pw1, sizeof(new_pw1), "New master password: ") != 0) goto fail;
    if (read_hidden_line(new_pw2, sizeof(new_pw2), "Confirm new master password: ") != 0) goto fail;

    if (strcmp(new_pw1, new_pw2) != 0) {
        fprintf(stderr, "New passwords did not match.\n");
        goto fail;
    }
    if (check_field("New master password", new_pw1, PWMAN_MASTER_MAX, /*allow_empty=*/0) != 0) {
        goto fail;
    }

    {
        int rc = vault_change_password(VAULT_PATH, old_pw, new_pw1);
        secure_unlock(old_pw, sizeof(old_pw));
        secure_unlock(new_pw1, sizeof(new_pw1));
        secure_unlock(new_pw2, sizeof(new_pw2));

        if (rc != 0) {
            fprintf(stderr, "Could not change master password.\n");
            return 1;
        }
    }
    printf("Master password changed.\n");
    return 0;

fail:
    secure_unlock(old_pw, sizeof(old_pw));
    secure_unlock(new_pw1, sizeof(new_pw1));
    secure_unlock(new_pw2, sizeof(new_pw2));
    return 1;
}

int main(int argc, char **argv) {
    security_harden(); /* disable core dumps, raise mlock limit if allowed -- before any secret exists */

    if (crypto_init() != 0) {
        fprintf(stderr, "Failed to initialize the cryptography library.\n");
        return 1;
    }

    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    const char *cmd = argv[1];

    if (strcmp(cmd, "init") == 0) {
        return cmd_init();
    } else if (strcmp(cmd, "add") == 0) {
        if (argc != 3) { usage(argv[0]); return 1; }
        return cmd_add(argv[2]);
    } else if (strcmp(cmd, "get") == 0) {
        if (argc != 3) { usage(argv[0]); return 1; }
        return cmd_get(argv[2]);
    } else if (strcmp(cmd, "list") == 0) {
        if (argc != 2) { usage(argv[0]); return 1; }
        return cmd_list();
    } else if (strcmp(cmd, "remove") == 0) {
        if (argc != 3) { usage(argv[0]); return 1; }
        return cmd_remove(argv[2]);
    } else if (strcmp(cmd, "passwd") == 0) {
        if (argc != 2) { usage(argv[0]); return 1; }
        return cmd_passwd();
    } else {
        usage(argv[0]);
        return 1;
    }
}
