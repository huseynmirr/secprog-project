#ifndef PWMAN_ENTRIES_H
#define PWMAN_ENTRIES_H

#include "common.h"

/* Serializes vault->entries into a newline-delimited, escaped text block.
 * Caller provides the output buffer. Returns the number of bytes written
 * (excluding the null terminator), or -1 if it doesn't fit. */
long serialize_entries(const Vault *vault, char *out, size_t out_size);

/* Parses a buffer produced by serialize_entries back into a Vault.
 * Returns 0 on success, -1 on a malformed buffer. */
int parse_entries(const char *buf, size_t buf_len, Vault *vault);

#endif
