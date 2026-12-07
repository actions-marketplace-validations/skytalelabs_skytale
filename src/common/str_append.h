/* Bounded string building for the client's small paths and URLs. */
#ifndef SKYTALE_STR_APPEND_H
#define SKYTALE_STR_APPEND_H

#include <stddef.h>
#include <string.h>

/* Append `src` at `at`, silently truncating to `cap` (terminator included).
 * Returns the new terminator's offset, the next call's `at`. */
static inline size_t str_append(char *dst, size_t cap, size_t at,
                                const char *src) {
    size_t room = cap - 1 - at;
    size_t n = strlen(src);
    if (n > room) n = room;
    memcpy(dst + at, src, n);
    dst[at + n] = '\0';
    return at + n;
}

#endif /* SKYTALE_STR_APPEND_H */
