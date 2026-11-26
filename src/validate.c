#include "validate.h"

#include <string.h>

int validate_field(const char *value, size_t max_len, int allow_empty,
                    const char **reason) {
    size_t len = strlen(value);

    if (len == 0 && !allow_empty) {
        *reason = "cannot be empty";
        return -1;
    }
    if (len >= max_len) {
        *reason = "is too long";
        return -1;
    }

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)value[i];
        /* Reject the whole C0 control range (0x00-0x1F) and DEL (0x7F).
         * This covers tab/newline/carriage-return (which would corrupt
         * the on-disk line format -- see entries.c) and also terminal
         * escape sequences (e.g. ESC = 0x1B) that a stored field could
         * otherwise inject into the terminal when later printed back by
         * `get` or `list`. */
        if (c < 0x20 || c == 0x7F) {
            *reason = "contains a control character";
            return -1;
        }
    }

    return 0;
}
