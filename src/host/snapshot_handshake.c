#include "snapshot_handshake.h"

int snapshot_handshake_cap(const SnapshotHandshake *h) {
    if (!h->retry.sleep_ms || !h->retry.delay || h->retry.attempts < 2) return 1;
    return h->retry.attempts;
}

const char *snapshot_handshake_reason(const char *reason) {
    return reason && reason[0] ? reason : "no reason reported";
}

/* Each wait names why the previous attempt failed. */
static void snapshot_handshake_note_retry(const SnapshotHandshake *h, int attempt,
                                          int cap, int delay_ms) {
    if (!h->err) return;
    (void)fprintf(h->err, "/snapshot attempt %d/%d failed (%s); retrying in %dms\n",
            attempt, cap, snapshot_handshake_reason(h->reason), delay_ms);
}

int snapshot_handshake_run(const SnapshotHandshake *h) {
    const int cap = snapshot_handshake_cap(h);
    /* No wait follows the last failure. */
    for (int attempt = 1; attempt <= cap; attempt++) {
        const int rc = h->attempt(h->attempt_ctx);
        if (rc == 0) return 0;
        /* A refused credential is final. */
        if (rc == SNAPSHOT_HANDSHAKE_FATAL) return -1;
        if (attempt < cap) {
            const int ms = backoff_delay_ms(h->retry.delay, attempt - 1);
            snapshot_handshake_note_retry(h, attempt, cap, ms);
            h->retry.sleep_ms(h->retry.sleep_ctx, ms);
        }
    }
    return -1;
}

