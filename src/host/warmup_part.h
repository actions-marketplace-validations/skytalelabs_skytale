/* The resumable part file behind the warmup download: the body lands in
 * "<warmup>.bin.part" and the next attempt asks for the rest with a Range
 * header. This owns that file (writes, digest check, discard) and the retry loop.
 * The transport is injected (WarmupDownload.fetch), so all egress stays in
 * http_egress.c. Header-only; libc plus OpenSSL EVP. */
#ifndef WARMUP_PART_H
#define WARMUP_PART_H

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "backoff_delay.h"
#include "slow_transfer.h"
#include "snapshot_body.h"

/* Bytes of a prior attempt still on disk. 0 if the file is absent. */
static inline long long warmup_part_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return 0;
    return (long long)st.st_size;
}

/* Streamed sha384 of a file against an expected SNAPSHOT_HASH_LEN hex digest. */
static inline int warmup_part_sha384_matches(const char *path,
                                             const char *expected) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha384(), NULL);
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        EVP_DigestUpdate(ctx, buf, n);
    fclose(f);
    unsigned char digest[SNAPSHOT_HASH_LEN / 2];
    unsigned int digest_len = 0;
    EVP_DigestFinal_ex(ctx, digest, &digest_len);
    EVP_MD_CTX_free(ctx);
    char hex[SNAPSHOT_HASH_LEN + 1];
    for (int i = 0; i < SNAPSHOT_HASH_LEN / 2; i++)
        snprintf(&hex[i * 2], 3, "%02x", digest[i]);
    return memcmp(hex, expected, SNAPSHOT_HASH_LEN) == 0;
}

/* Where one attempt's body is written; positioned on the first write, since
 * the offset depends on the response status. */
typedef struct {
    FILE *f;
    long long written;
    int positioned;
    int replaced;  /* body started at byte zero, so the part file shrinks */
    int error;
} WarmupPartSink;

static inline int warmup_part_sink_open(WarmupPartSink *s, const char *path,
                                        long long resume_from) {
    s->f = fopen(path, resume_from > 0 ? "r+b" : "wb");
    s->written = 0;
    s->positioned = 0;
    s->replaced = 0;
    s->error = 0;
    return s->f != NULL;
}

static inline int warmup_part_sink_position(WarmupPartSink *s, long long offset) {
    if (fseeko(s->f, (off_t)offset, SEEK_SET) != 0) { s->error = 1; return 0; }
    s->replaced = (offset == 0);
    s->positioned = 1;
    return 1;
}

static inline size_t warmup_part_sink_write(WarmupPartSink *s, const void *buf,
                                            size_t len) {
    if (fwrite(buf, 1, len, s->f) != len) { s->error = 1; return 0; }
    s->written += (long long)len;
    return len;
}

/* A body that restarted at byte zero is truncated to its length, so no stale tail
 * remains. Flush first: ftruncate acts on the fd, past unflushed stdio bytes. */
static inline void warmup_part_sink_close(WarmupPartSink *s) {
    if (s->replaced) {
        fflush(s->f);
        if (ftruncate(fileno(s->f), (off_t)s->written) != 0) s->error = 1;
    }
    fclose(s->f);
    s->f = NULL;
}

/* Fetch one attempt into part_path, resuming from resume_from bytes.
 * Returns 0 on a complete 2xx body. */
typedef int (*WarmupFetchFn)(void *ctx, const char *part_path,
                             long long resume_from);

typedef struct {
    WarmupFetchFn fetch;   /* injected transport; the only network step */
    void *ctx;             /* passed back to fetch */
    FILE *err;             /* progress/retry sink; NULL reports nothing */
    char *last_error;      /* the transport leaves its reason here */
    size_t last_error_len;
    int attempts;
    /* The wait between attempts, as SnapshotRetry grants it to the /snapshot
     * ladder. With either of the two NULL the attempts run back-to-back. */
    BackoffDelay *delay;
    void (*sleep_ms)(void *ctx, int ms);
    void *sleep_ctx;
} WarmupDownload;

#define WARMUP_DOWNLOAD_LABEL "warmup download"

/* Enough for a dropping link to finish by resuming; few enough that an
 * unreachable server fails promptly. */
#define WARMUP_DOWNLOAD_ATTEMPTS 4

static inline void warmup_download_set_error(const WarmupDownload *d,
                                             const char *reason) {
    if (d->last_error && d->last_error_len)
        snprintf(d->last_error, d->last_error_len, "%s", reason);
}

/* One attempt: 0 when the verified blob is installed at final_path, else -1. The
 * part file is kept for resuming, except on a hash mismatch, where it is discarded. */
static inline int warmup_download_attempt(const WarmupDownload *d,
                                          const char *part_path,
                                          const char *final_path,
                                          const char *expected_sha) {
    if (d->fetch(d->ctx, part_path, warmup_part_size(part_path)) != 0)
        return -1;
    if (warmup_part_size(part_path) == 0) {
        unlink(part_path);
        warmup_download_set_error(d, "truncated response");
        return -1;
    }
    if (!warmup_part_sha384_matches(part_path, expected_sha)) {
        unlink(part_path);
        warmup_download_set_error(d, "hash mismatch");
        return -1;
    }
    if (rename(part_path, final_path) != 0) {
        unlink(part_path);
        char msg[600];
        snprintf(msg, sizeof(msg), "could not install %s", final_path);
        warmup_download_set_error(d, msg);
        return -1;
    }
    return 0;
}

/* Backoff before the next attempt, so a blip has time to clear and a server-side
 * outage is not hit by every client four times in a row. */
static inline void warmup_download_wait(const WarmupDownload *d, int attempt) {
    if (!d->delay || !d->sleep_ms) return;
    d->sleep_ms(d->sleep_ctx, backoff_delay_ms(d->delay, attempt - 1));
}

/* Bounded retries, each resuming from the part file. Every failed attempt and
 * the final give-up are reported on the error sink. */
static inline int warmup_download_run(const WarmupDownload *d,
                                      const char *part_path,
                                      const char *final_path,
                                      const char *expected_sha) {
    /* No wait follows the last failure. */
    for (int attempt = 1; attempt <= d->attempts; attempt++) {
        if (warmup_download_attempt(d, part_path, final_path, expected_sha) == 0)
            return 0;
        if (attempt < d->attempts) {
            slow_transfer_report_retry(d->err, WARMUP_DOWNLOAD_LABEL, attempt,
                                       d->attempts, d->last_error,
                                       warmup_part_size(part_path));
            warmup_download_wait(d, attempt);
        }
    }
    slow_transfer_report_failed(d->err, WARMUP_DOWNLOAD_LABEL, d->attempts,
                                d->last_error);
    return -1;
}

#endif /* WARMUP_PART_H */
