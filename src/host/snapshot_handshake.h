/* The retry ladder around GET /snapshot: how many tries, the wait between
 * them, and the line saying why a try failed. The attempt, wait and jitter
 * are injected; with no sleep injected there is exactly one attempt. */
#ifndef SKYTALE_SNAPSHOT_HANDSHAKE_H
#define SKYTALE_SNAPSHOT_HANDSHAKE_H

#include <stdio.h>

#include "backoff_delay.h"

/* Four tries: waits of 200ms, 400ms and 800ms plus jitter. */
#define SNAPSHOT_HANDSHAKE_ATTEMPTS 4

/* Ends the ladder at once: the server refused the credential. Any other
 * non-zero return may be retried. */
#define SNAPSHOT_HANDSHAKE_FATAL 1

/* What the caller grants the ladder; a zero value is one attempt. */
typedef struct {
    int attempts;                         /* total tries; under 2 disables the ladder */
    BackoffDelay *delay;                  /* jitter state */
    void (*sleep_ms)(void *ctx, int ms);  /* the wait itself; NULL disables the ladder */
    void *sleep_ctx;
} SnapshotRetry;

typedef struct {
    /* One handshake: 0 on success, SNAPSHOT_HANDSHAKE_FATAL when no retry
     * can change the answer, any other non-zero for a lost attempt. */
    int (*attempt)(void *ctx);
    void *attempt_ctx;
    const char *reason;         /* buffer the attempt leaves its failure reason in; may be NULL */
    FILE *err;                  /* retry narration; NULL is silent */
    SnapshotRetry retry;
} SnapshotHandshake;

/* Tries the ladder makes: 1 unless a wait, jitter and 2+ attempts are granted. */
int snapshot_handshake_cap(const SnapshotHandshake *h);

/* The reason an attempt left, or "no reason reported". */
const char *snapshot_handshake_reason(const char *reason);

/* Attempt until success (0) or the tries run out (-1). Only retries are
 * logged; the caller reports the final failure. */
int snapshot_handshake_run(const SnapshotHandshake *h);

#endif /* SKYTALE_SNAPSHOT_HANDSHAKE_H */
