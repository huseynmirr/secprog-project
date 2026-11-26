#include "pwlog.h"

#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

void log_event(const char *event, const char *detail) {
    /* Open with O_APPEND semantics via "a" mode so concurrent/successive
     * invocations of pwman never truncate or interleave-corrupt each
     * other's lines. Created privately: if this is the first write, the
     * file doesn't exist yet, so we fix its permissions to 0600
     * immediately after creating it (matches the vault's own permission
     * model -- see storage.c). */
    FILE *f = fopen(PWMAN_LOG_PATH, "a");
    if (!f) {
        return; /* best-effort: logging must never crash or block pwman */
    }
    chmod(PWMAN_LOG_PATH, S_IRUSR | S_IWUSR);

    time_t now = time(NULL);
    struct tm tm_utc;
    gmtime_r(&now, &tm_utc);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);

    if (detail) {
        fprintf(f, "%s %s uid=%ld %s\n", ts, event, (long)getuid(), detail);
    } else {
        fprintf(f, "%s %s uid=%ld\n", ts, event, (long)getuid());
    }

    fclose(f);
}
