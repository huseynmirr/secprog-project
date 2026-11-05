#include "entries.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Format: one entry per line, fields separated by '\t':
 *   name\tusername\tpassword\tnotes\n
 *
 * Simplification for Checkpoint 2: field values are not allowed to contain
 * tab or newline characters -- those are stripped at input time in main.c
 * before an entry is ever stored. A real escaping scheme (or swapping this
 * for a proper JSON library) is planned for the next checkpoint; the vault
 * header/crypto format already matches what a JSON payload would need, so
 * only this serializer would have to change. */

long serialize_entries(const Vault *vault, char *out, size_t out_size) {
    size_t pos = 0;
    for (size_t i = 0; i < vault->count; i++) {
        const Entry *e = &vault->entries[i];
        int n = snprintf(out + pos, out_size - pos, "%s\t%s\t%s\t%s\n",
                          e->name, e->username, e->password, e->notes);
        if (n < 0 || (size_t)n >= out_size - pos) {
            return -1; /* didn't fit */
        }
        pos += (size_t)n;
    }
    return (long)pos;
}

static int split_fields(char *line, char *fields[4]) {
    for (int i = 0; i < 4; i++) {
        fields[i] = line;
        char *tab = strchr(line, '\t');
        if (i < 3) {
            if (!tab) return -1;
            *tab = '\0';
            line = tab + 1;
        } else {
            if (tab) return -1; /* too many fields */
        }
    }
    return 0;
}

int parse_entries(const char *buf, size_t buf_len, Vault *vault) {
    vault->count = 0;
    if (buf_len == 0) {
        return 0; /* empty vault */
    }

    /* Work on a mutable copy so we can split lines in place. */
    char *copy = malloc(buf_len + 1);
    if (!copy) return -1;
    memcpy(copy, buf, buf_len);
    copy[buf_len] = '\0';

    char *saveptr = NULL;
    char *line = strtok_r(copy, "\n", &saveptr);
    int rc = 0;

    while (line) {
        if (vault->count >= PWMAN_MAX_ENTRIES) {
            rc = -1;
            break;
        }
        char *fields[4];
        if (split_fields(line, fields) != 0) {
            rc = -1;
            break;
        }
        Entry *e = &vault->entries[vault->count];
        snprintf(e->name, PWMAN_NAME_MAX, "%s", fields[0]);
        snprintf(e->username, PWMAN_USER_MAX, "%s", fields[1]);
        snprintf(e->password, PWMAN_PASS_MAX, "%s", fields[2]);
        snprintf(e->notes, PWMAN_NOTES_MAX, "%s", fields[3]);
        vault->count++;

        line = strtok_r(NULL, "\n", &saveptr);
    }

    free(copy);
    return rc;
}
