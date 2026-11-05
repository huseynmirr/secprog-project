#include "common.h"
#include "crypto.h"
#include "storage.h"
#include "term.h"

#include <stdio.h>
#include <string.h>

/* First-level validation on an entry name supplied on the command line:
 * reject empty names, names that don't fit the fixed-size field, and
 * control characters that would break the on-disk line format. */
static int validate_name(const char *name) {
    size_t len = strlen(name);
    if (len == 0) {
        fprintf(stderr, "Entry name cannot be empty.\n");
        return -1;
    }
    if (len >= PWMAN_NAME_MAX) {
        fprintf(stderr, "Entry name is too long (max %d characters).\n", PWMAN_NAME_MAX - 1);
        return -1;
    }
    for (const char *p = name; *p; p++) {
        if (*p == '\t' || *p == '\n' || *p == '\r') {
            fprintf(stderr, "Entry name cannot contain tabs or newlines.\n");
            return -1;
        }
    }
    return 0;
}

static void strip_control_chars(char *s) {
    /* Entry fields are stored as tab/newline-delimited text (see
     * entries.c), so strip any tab or newline the user typed to keep
     * the on-disk format well-formed. */
    for (char *p = s; *p; p++) {
        if (*p == '\t' || *p == '\n' || *p == '\r') {
            *p = ' ';
        }
    }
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
    if (read_hidden_line(pw1, sizeof(pw1), "New master password: ") != 0) return 1;
    if (read_hidden_line(pw2, sizeof(pw2), "Confirm master password: ") != 0) return 1;

    if (strcmp(pw1, pw2) != 0) {
        fprintf(stderr, "Passwords did not match.\n");
        sodium_memzero(pw1, sizeof(pw1));
        sodium_memzero(pw2, sizeof(pw2));
        return 1;
    }
    if (strlen(pw1) == 0) {
        fprintf(stderr, "Master password cannot be empty.\n");
        return 1;
    }

    int rc = vault_create(VAULT_PATH, pw1);
    sodium_memzero(pw1, sizeof(pw1));
    sodium_memzero(pw2, sizeof(pw2));

    if (rc != 0) {
        fprintf(stderr, "Could not create vault (does %s already exist?).\n", VAULT_PATH);
        return 1;
    }
    printf("Vault created at %s\n", VAULT_PATH);
    return 0;
}

static int cmd_add(const char *name) {
    if (validate_name(name) != 0) return 1;

    char master[PWMAN_MASTER_MAX];
    if (prompt_master_password(master, sizeof(master)) != 0) return 1;

    Vault vault;
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, "Could not unlock vault: wrong master password, or vault missing/corrupt.\n");
        sodium_memzero(master, sizeof(master));
        return 1;
    }

    for (size_t i = 0; i < vault.count; i++) {
        if (strcmp(vault.entries[i].name, name) == 0) {
            fprintf(stderr, "An entry named '%s' already exists.\n", name);
            sodium_memzero(master, sizeof(master));
            sodium_memzero(&vault, sizeof(vault));
            return 1;
        }
    }
    if (vault.count >= PWMAN_MAX_ENTRIES) {
        fprintf(stderr, "Vault is full.\n");
        sodium_memzero(master, sizeof(master));
        sodium_memzero(&vault, sizeof(vault));
        return 1;
    }

    Entry *e = &vault.entries[vault.count];
    snprintf(e->name, PWMAN_NAME_MAX, "%s", name);
    strip_control_chars(e->name);

    if (read_line(e->username, PWMAN_USER_MAX, "Username: ") != 0) return 1;
    strip_control_chars(e->username);

    if (read_hidden_line(e->password, PWMAN_PASS_MAX, "Entry password: ") != 0) return 1;
    strip_control_chars(e->password);

    if (read_line(e->notes, PWMAN_NOTES_MAX, "Notes (optional): ") != 0) return 1;
    strip_control_chars(e->notes);

    vault.count++;

    int rc = vault_save(VAULT_PATH, master, &vault);
    sodium_memzero(master, sizeof(master));
    sodium_memzero(&vault, sizeof(vault));

    if (rc != 0) {
        fprintf(stderr, "Failed to save vault.\n");
        return 1;
    }
    printf("Added '%s'.\n", name);
    return 0;
}

static int cmd_get(const char *name) {
    if (validate_name(name) != 0) return 1;

    char master[PWMAN_MASTER_MAX];
    if (prompt_master_password(master, sizeof(master)) != 0) return 1;

    Vault vault;
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, "Could not unlock vault: wrong master password, or vault missing/corrupt.\n");
        sodium_memzero(master, sizeof(master));
        return 1;
    }
    sodium_memzero(master, sizeof(master));

    for (size_t i = 0; i < vault.count; i++) {
        if (strcmp(vault.entries[i].name, name) == 0) {
            Entry *e = &vault.entries[i];
            printf("Name:     %s\n", e->name);
            printf("Username: %s\n", e->username);
            printf("Password: %s\n", e->password); /* explicit request -- this is the point of `get` */
            printf("Notes:    %s\n", e->notes);
            sodium_memzero(&vault, sizeof(vault));
            return 0;
        }
    }
    fprintf(stderr, "No entry named '%s'.\n", name);
    sodium_memzero(&vault, sizeof(vault));
    return 1;
}

static int cmd_list(void) {
    char master[PWMAN_MASTER_MAX];
    if (prompt_master_password(master, sizeof(master)) != 0) return 1;

    Vault vault;
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, "Could not unlock vault: wrong master password, or vault missing/corrupt.\n");
        sodium_memzero(master, sizeof(master));
        return 1;
    }
    sodium_memzero(master, sizeof(master));

    if (vault.count == 0) {
        printf("(vault is empty)\n");
    }
    for (size_t i = 0; i < vault.count; i++) {
        printf("%s\n", vault.entries[i].name); /* names only -- never passwords */
    }
    sodium_memzero(&vault, sizeof(vault));
    return 0;
}

static int cmd_remove(const char *name) {
    if (validate_name(name) != 0) return 1;

    char master[PWMAN_MASTER_MAX];
    if (prompt_master_password(master, sizeof(master)) != 0) return 1;

    Vault vault;
    if (vault_open(VAULT_PATH, master, &vault) != 0) {
        fprintf(stderr, "Could not unlock vault: wrong master password, or vault missing/corrupt.\n");
        sodium_memzero(master, sizeof(master));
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
        fprintf(stderr, "No entry named '%s'.\n", name);
        sodium_memzero(master, sizeof(master));
        sodium_memzero(&vault, sizeof(vault));
        return 1;
    }

    for (size_t i = found; i + 1 < vault.count; i++) {
        vault.entries[i] = vault.entries[i + 1];
    }
    vault.count--;

    int rc = vault_save(VAULT_PATH, master, &vault);
    sodium_memzero(master, sizeof(master));
    sodium_memzero(&vault, sizeof(vault));

    if (rc != 0) {
        fprintf(stderr, "Failed to save vault.\n");
        return 1;
    }
    printf("Removed '%s'.\n", name);
    return 0;
}

static int cmd_passwd(void) {
    char old_pw[PWMAN_MASTER_MAX], new_pw1[PWMAN_MASTER_MAX], new_pw2[PWMAN_MASTER_MAX];
    if (read_hidden_line(old_pw, sizeof(old_pw), "Current master password: ") != 0) return 1;
    if (read_hidden_line(new_pw1, sizeof(new_pw1), "New master password: ") != 0) return 1;
    if (read_hidden_line(new_pw2, sizeof(new_pw2), "Confirm new master password: ") != 0) return 1;

    if (strcmp(new_pw1, new_pw2) != 0) {
        fprintf(stderr, "New passwords did not match.\n");
        sodium_memzero(old_pw, sizeof(old_pw));
        sodium_memzero(new_pw1, sizeof(new_pw1));
        sodium_memzero(new_pw2, sizeof(new_pw2));
        return 1;
    }

    int rc = vault_change_password(VAULT_PATH, old_pw, new_pw1);
    sodium_memzero(old_pw, sizeof(old_pw));
    sodium_memzero(new_pw1, sizeof(new_pw1));
    sodium_memzero(new_pw2, sizeof(new_pw2));

    if (rc != 0) {
        fprintf(stderr, "Could not change master password (wrong current password?).\n");
        return 1;
    }
    printf("Master password changed.\n");
    return 0;
}

int main(int argc, char **argv) {
    if (crypto_init() != 0) {
        fprintf(stderr, "Failed to initialize libsodium.\n");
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
