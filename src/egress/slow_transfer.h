/* Resume, stall abort and progress reporting for the client's large
 * transfers. A NULL sink is a silent transfer.
 */
#ifndef SLOW_TRANSFER_H
#define SLOW_TRANSFER_H

#include <stdio.h>

/* Transfers above this size get progress lines. */
#define SLOW_TRANSFER_MIN_BYTES (1024 * 1024)

/* Under 1 KB/s for 30 s is a stall; anything faster may take as long as it needs. */
#define SLOW_TRANSFER_STALL_BPS 1024L
#define SLOW_TRANSFER_STALL_SECS 30L

#define SLOW_TRANSFER_REPORT_STEP (4LL * 1024 * 1024)

typedef struct {
    FILE *sink;              /* injected; NULL reports nothing */
    const char *label;       /* "warmup download", "key upload" */
    long long resume_from;   /* bytes already on disk from a prior attempt */
    long long report_step;
    long long last_reported; /* bytes moved when the last line was written */
} SlowTransfer;

static inline void slow_transfer_init(SlowTransfer *t, const char *label,
                                      long long resume_from,
                                      long long report_step, FILE *sink) {
    t->sink = sink;
    t->label = label;
    t->resume_from = resume_from > 0 ? resume_from : 0;
    t->report_step = report_step > 0 ? report_step : SLOW_TRANSFER_REPORT_STEP;
    t->last_reported = 0;
}

/* Bytes as "12.3 MB". */
static inline void slow_transfer_format_mb(char *out, size_t out_len,
                                           long long bytes) {
    long long tenths = (bytes * 10 + 524288) / 1048576;
    snprintf(out, out_len, "%lld.%lld MB", tenths / 10, tenths % 10);
}

/* 1 with a Range header in out; 0 (out empty) when starting at byte zero. */
static inline int slow_transfer_range_header(const SlowTransfer *t, char *out,
                                             size_t out_len) {
    if (t->resume_from <= 0) {
        out[0] = '\0';
        return 0;
    }
    snprintf(out, out_len, "Range: bytes=%lld-", t->resume_from);
    return 1;
}

/* A 206 continues at resume_from; any other status is the whole object,
 * written from byte zero. */
static inline long long slow_transfer_write_offset(const SlowTransfer *t,
                                                   long http_code) {
    return (t->resume_from > 0 && http_code == 206) ? t->resume_from : 0;
}

/* At most one line per report_step bytes; announced is 0 when unknown.
 * Returns 1 if a line was written. */
static inline int slow_transfer_tick(SlowTransfer *t, long long moved,
                                     long long announced) {
    if (!t->sink || moved <= 0) return 0;
    if (moved - t->last_reported < t->report_step) return 0;
    t->last_reported = moved;
    char done[32];
    slow_transfer_format_mb(done, sizeof(done), t->resume_from + moved);
    if (announced > 0) {
        char total[32];
        long long total_bytes = t->resume_from + announced;
        slow_transfer_format_mb(total, sizeof(total), total_bytes);
        fprintf(t->sink, "skytale: %s %s / %s (%lld%%)\n", t->label, done, total,
                ((t->resume_from + moved) * 100) / total_bytes);
    } else {
        fprintf(t->sink, "skytale: %s %s\n", t->label, done);
    }
    fflush(t->sink);
    return 1;
}

static inline void slow_transfer_finish(const SlowTransfer *t,
                                        long long moved) {
    if (!t->sink) return;
    char done[32];
    slow_transfer_format_mb(done, sizeof(done), t->resume_from + moved);
    fprintf(t->sink, "skytale: %s complete (%s)\n", t->label, done);
    fflush(t->sink);
}

/* kept is the bytes on disk the next attempt resumes from, or 0. */
static inline void slow_transfer_report_retry(FILE *sink, const char *label,
                                              int attempt, int attempts,
                                              const char *reason,
                                              long long kept) {
    if (!sink) return;
    if (kept > 0) {
        char have[32];
        slow_transfer_format_mb(have, sizeof(have), kept);
        fprintf(sink, "skytale: %s attempt %d/%d failed (%s); %s kept, resuming\n",
                label, attempt, attempts, reason, have);
    } else {
        fprintf(sink, "skytale: %s attempt %d/%d failed (%s); retrying\n",
                label, attempt, attempts, reason);
    }
    fflush(sink);
}

static inline void slow_transfer_report_failed(FILE *sink, const char *label,
                                               int attempts,
                                               const char *reason) {
    if (!sink) return;
    fprintf(sink, "skytale: %s failed after %d attempts: %s\n", label, attempts,
            reason);
    fflush(sink);
}

#endif /* SLOW_TRANSFER_H */
