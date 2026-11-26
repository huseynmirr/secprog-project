#ifndef PWMAN_VALIDATE_H
#define PWMAN_VALIDATE_H

#include <stddef.h>

/* Checkpoint 3: full input validation and sanitization.
 *
 * Every field the user types -- the entry name given on the command line,
 * and the username/password/notes typed interactively -- is validated
 * against the same two rules before it is ever stored or used:
 *
 *   1. Length: must fit the fixed-size field it will be copied into
 *      (strictly less than max_len, leaving room for the terminator).
 *   2. Content: must not contain raw control characters (0x00-0x1F, 0x7F).
 *      This is what actually matters for this program, for two reasons:
 *        - Entries are stored in a tab/newline-delimited text format
 *          (see entries.c). A tab or newline inside a field would be
 *          indistinguishable from a field separator, letting a malicious
 *          or malformed entry corrupt the parser for every entry after
 *          it (a user-controlled file-format injection).
 *        - This program never passes user input to a shell, builds no
 *          file paths from entry data, and makes no filesystem calls with
 *          user-controlled strings (the vault path is a fixed constant,
 *          VAULT_PATH, never taken from entry data or argv). So the two
 *          specific attacks the course asks about -- command injection
 *          and path traversal -- have no path into this program through
 *          entry fields in the first place; validate_field's control
 *          character check is nonetheless kept broad (rejects the whole
 *          C0 control range, not just tab/newline) as defense in depth,
 *          and is documented again in REPORT.md's Security Analysis.
 *
 * All functions return 0 if the field is valid, -1 otherwise. On
 * rejection, *reason is set to point at a short static string describing
 * why (safe to print directly to the user -- it never echoes the
 * rejected input itself, so a field containing e.g. an embedded escape
 * sequence can't be used to spoof terminal output). */

int validate_field(const char *value, size_t max_len, int allow_empty,
                    const char **reason);

#endif
