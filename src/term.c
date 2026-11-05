#include "term.h"

#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static void strip_newline(char *s) {
    size_t len = strlen(s);
    if (len > 0 && s[len - 1] == '\n') {
        s[len - 1] = '\0';
    }
}

int read_hidden_line(char *buf, size_t buflen, const char *prompt) {
    if (prompt) {
        fputs(prompt, stdout);
        fflush(stdout);
    }

    struct termios old_term, new_term;
    if (tcgetattr(STDIN_FILENO, &old_term) != 0) {
        /* stdin isn't a real terminal (piped/redirected input) -- there's
         * no echo to disable in the first place, so just read normally
         * instead of failing the whole command. */
        fprintf(stderr, "(warning: input is not a terminal; it will not be hidden)\n");
        return read_line(buf, buflen, NULL);
    }
    new_term = old_term;
    new_term.c_lflag &= ~((tcflag_t)ECHO); /* turn off echo, keep canonical mode */
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &new_term) != 0) {
        return -1;
    }

    char *res = fgets(buf, (int)buflen, stdin);

    /* always restore, even on failure */
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old_term);
    fputc('\n', stdout); /* user's Enter key wasn't echoed */

    if (!res) {
        return -1;
    }
    strip_newline(buf);
    return 0;
}

int read_line(char *buf, size_t buflen, const char *prompt) {
    if (prompt) {
        fputs(prompt, stdout);
        fflush(stdout);
    }
    char *res = fgets(buf, (int)buflen, stdin);
    if (!res) {
        return -1;
    }
    strip_newline(buf);
    return 0;
}
