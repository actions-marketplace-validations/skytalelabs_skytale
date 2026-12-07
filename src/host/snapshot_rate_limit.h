/* The line the reader gets when /snapshot refuses a key for making too many
 * requests. Pure: no I/O. */
#ifndef SKYTALE_SNAPSHOT_RATE_LIMIT_H
#define SKYTALE_SNAPSHOT_RATE_LIMIT_H

#include <stddef.h>
#include <stdio.h>

#define SNAPSHOT_RATE_LIMIT_SECS_PER_MIN 60L

/* Room for the wait the line names. The line itself is written into the
 * caller's buffer, which WARMUP_LOAD_TEXT_CAP sizes. */
#define SNAPSHOT_RATE_LIMIT_WAIT_CAP 32

/* The wait in one unit: seconds under a minute, else minutes rounded up, so
 * the time named has really passed by the time the reader acts on it. */
static inline void snapshot_rate_limit_wait(long secs, char *out, size_t cap) {
    const long per_min = SNAPSHOT_RATE_LIMIT_SECS_PER_MIN;
    if (secs < per_min) {
        (void)snprintf(out, cap, "%ld second%s", secs, secs == 1 ? "" : "s");
        return;
    }
    const long mins = (secs + per_min - 1) / per_min;
    (void)snprintf(out, cap, "%ld minute%s", mins, mins == 1 ? "" : "s");
}

/* Why there is no index and what to do about it: the limit named as the limit,
 * and the wait the server gave. No repair shortens a budget, so none is
 * offered; a reply that named no wait leaves the wait unsaid rather than
 * inventing one. */
static inline void snapshot_rate_limit_text(long retry_after_s, const char *index_name,
                                            const char *product, char *out, size_t cap) {
    if (retry_after_s <= 0) {
        (void)snprintf(out, cap, "Error: %s not loaded: this API key has made too many "
                                 "/snapshot requests. Try again later.", index_name);
        return;
    }
    char wait[SNAPSHOT_RATE_LIMIT_WAIT_CAP];
    snapshot_rate_limit_wait(retry_after_s, wait, sizeof(wait));
    (void)snprintf(out, cap, "Error: %s not loaded: this API key has made too many /snapshot "
                             "requests. Wait %s, then run %s again.", index_name, wait, product);
}

#endif /* SKYTALE_SNAPSHOT_RATE_LIMIT_H */
