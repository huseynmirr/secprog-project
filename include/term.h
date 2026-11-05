#ifndef PWMAN_TERM_H
#define PWMAN_TERM_H

#include <stddef.h>

/* Reads a line from stdin with terminal echo disabled (for secrets).
 * Strips the trailing newline. Returns 0 on success, -1 on error. */
int read_hidden_line(char *buf, size_t buflen, const char *prompt);

/* Reads a line from stdin normally (echo on). Strips trailing newline.
 * Returns 0 on success, -1 on error. */
int read_line(char *buf, size_t buflen, const char *prompt);

#endif
