/* Warmup acquisition: the /snapshot handshake (which carries the AES key), the
 * resumable /warmup download and the load-retry ladder. Every input and every
 * piece of state it advances lives in a WarmupFetch. No transfer happens here:
 * both GETs arrive as callables, so http_egress.c is the one place a byte reaches the wire. */
#ifndef SKYTALE_WARMUP_FETCH_H
#define SKYTALE_WARMUP_FETCH_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "client_product.h"
#include "search_channel.h"
#include "http_egress.h"
#include "server_probe.h"
#include "slow_transfer.h"
#include "snapshot_handshake.h"
#include "snapshot_state.h"
#include "usage_notice.h"
#include "version_compat_check.h"
#include "warmup_part.h"

/* The last /snapshot carried no key, so nothing was decrypted. Distinct
 * from every code the loader returns (-1, -2, -3). */
#define WARMUP_FETCH_NO_KEY (-4)

/* Initial load, one decrypt-failure recovery and one snapshot-rotation recovery;
 * the cap keeps the recovery from looping. */
#define WARMUP_FETCH_LOAD_ATTEMPTS 3

typedef struct {
    /* Where the warmup comes from and where it lands. */
    const char *server_url;
    const char *api_key;
    const char *index;           /* X-Skytale-Index; NULL names the pinned one */
    const char *data_dir;
    /* This binary's release, for the compat verdict. */
    const char *client_release;
    /* Which executable this is, named with its installer in the out-of-date line. */
    ClientProduct product;
    /* What the compat verdict tells a client newer than its server. */
    const char *compat_too_new;
    FILE *err;                    /* progress and retry lines; NULL is silent */

    /* State this module advances, owned by the value. */
    SnapshotState *snapshot;
    VersionCompatCheck compat;    /* rewritten by every warmup_fetch_snapshot */
    /* What the GETs were told about the allowance (usage_notice.h). Owned here:
     * a spent allowance refuses the session's first request, and the verdict must outlive it. */
    UsageNotice usage;
    volatile int loaded;          /* 1 once a blob loaded */
    /* The last handshake was refused for the credential itself (server_probe.h),
     * which no repair fixes. Rewritten by every warmup_fetch_snapshot. */
    int key_refused;
    /* The 5xx the last handshake failed on, else 0. Rewritten by every warmup_fetch_snapshot. */
    long server_failed;
    /* The last handshake was refused for making too many requests
     * (snapshot_rate_limit.h), with the Retry-After it named, 0 for none.
     * Both rewritten by every warmup_fetch_snapshot. */
    int rate_limited;
    long retry_after_s;
    char *last_error;             /* the transport leaves its reason here */
    size_t last_error_len;
    /* The wait and jitter both ladders here retry on -- the /snapshot handshake
     * (snapshot_handshake.h) and the warmup download. A zero value is one attempt. */
    SnapshotRetry retry;

    /* Collaborators. */
    int (*get_authed)(void *ctx, const char *url, CurlBuf *resp, long timeout);
    void *get_ctx;                /* passed to get_authed */
    CURLcode (*perform)(const EgressRequest *req, CurlBuf *resp);
    int (*load_encrypted)(void *load_ctx, const char *path, const uint8_t *key,
                          size_t key_len);
    /* Passed through to load_encrypted. */
    void *load_ctx;
} WarmupFetch;

/* GET /snapshot, made every start since the key is never on disk. Fills the snapshot
 * state and compat verdict; -1 on failure leaves both untouched. The allowance is
 * recorded in `usage` either way; a refused key sets `key_refused` and a refusal
 * for rate sets `rate_limited`, neither of them retried. */
int warmup_fetch_snapshot(WarmupFetch *w);

/* Delete unsuffixed and non-current cache files in the data dir. The per-name
 * verdict, including the ".part" rule, lives in warmup_cache.h. */
void warmup_fetch_cleanup_caches(WarmupFetch *w);

/* The headers one warmup GET carries: auth, the snapshot id, and a Range when a prior attempt left bytes on disk. */
void warmup_fetch_headers(WarmupFetch *w, const SlowTransfer *prog, HdrSet *h);

/* One WarmupFetchFn attempt (warmup_part.h): GET the warmup into part_path from
 * resume_from, restarting at zero when that exceeds the published size. Aborts
 * on a stall, with no wall-clock cap. 0 on a complete 2xx body. */
int warmup_fetch_attempt(void *ctx, const char *part_path,
                         long long resume_from);

/* Download the blob this snapshot names into warmup_path, resuming across
 * attempts. 0 on a verified install, -1 otherwise. */
int warmup_fetch_download(WarmupFetch *w, const char *warmup_path);

/* Load the blob at warmup_path, downloading and re-fetching /snapshot as
 * the failure calls for. Returns >= 0 (and sets `loaded`), -2/-3
 * when the published file names a protocol this binary does not speak, and
 * -1 when the attempts ran out. */
int warmup_fetch_load(WarmupFetch *w, const char *warmup_path);

/* Last line of the updater's log, for --compat. */
void warmup_fetch_print_last_update_event(const char *data_dir, FILE *out);

#endif /* SKYTALE_WARMUP_FETCH_H */
