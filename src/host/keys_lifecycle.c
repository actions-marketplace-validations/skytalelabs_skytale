#include "keys_lifecycle.h"

#include "home_lock.h"
#include "keys_backoff.h"
#include "protocol_marker.h"
#include "server_error.h"
#include "version.h"

/* What to restart once the key file is removed. */
#define KEYS_RESTART_HINT "restart your MCP client"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#define KEYS_PATH_CAP 600

/* The secret key file, as a user would type it. */
#define PRIVATE_KEY_HINT "~/.%s/data/private_ctx.bin"

void keys_lifecycle_hash_hex(const uint8_t *body, size_t len,
                             char out[KEYS_HASH_HEX_LEN + 1]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    EVP_Digest(body, len, digest, &digest_len, EVP_sha384(), NULL);
    for (size_t i = 0; i < KEYS_HASH_HEX_LEN / 2; i++) {
        out[2 * i] = hex[digest[i] >> 4];
        out[(2 * i) + 1] = hex[digest[i] & 0xf];
    }
    out[KEYS_HASH_HEX_LEN] = '\0';
}

static void private_key_path(const KeysLifecycle *k, char path[KEYS_PATH_CAP]) {
    (void)snprintf(path, KEYS_PATH_CAP, "%s/private_ctx.bin", k->data_dir);
}

/* Why a shut gate sends nothing; a spent allowance and an unhealthy
 * server have different remedies. */
static void explain_wait(const KeysLifecycle *k, const KeysUploadGate *gate,
                         const char *marker_path) {
    if (gate->kind == KEYS_UPLOAD_WAIT_QUOTA) {
        keys_upload_quota_text(k->last_error, k->last_error_cap, gate->with.quota.resets_in_s);
        return;
    }
    const uint32_t failures = gate->with.unhealthy.failures;
    (void)snprintf(k->last_error, k->last_error_cap,
                   "server unhealthy (%u prior /cache failure%s); "
                   "retry in %" PRIu64 "s. Force retry: rm %s",
                   failures, failures == 1 ? "" : "s",
                   gate->with.unhealthy.remaining_s, marker_path);
}

static void note(const KeysLifecycle *k, const char *fmt, ...) {
    if (!k->log) return;
    va_list ap;
    va_start(ap, fmt);
    (void)vfprintf(k->log, fmt, ap);
    va_end(ap);
    (void)fflush(k->log);
}

/* Retried once on a transport failure (no HTTP status). */
static int post_with_retry(const KeysLifecycle *k, const char *url,
                           const uint8_t *body, size_t len, KeysReply *reply) {
    int rc = k->deps.post(k->deps.ctx, url, body, len, reply);
    if (rc == 0 || reply->http_code != 0) return rc;

    free(reply->data);
    reply->data = NULL;
    note(k, "skytale: %s attempt %d/%d failed (%s); retrying\n",
         KEY_UPLOAD_LABEL, 1, KEY_UPLOAD_ATTEMPTS, k->last_error);
    k->deps.sleep_ms(k->deps.ctx, backoff_delay_ms(k->retry_delay, 0));
    rc = k->deps.post(k->deps.ctx, url, body, len, reply);
    if (rc != 0 && reply->http_code == 0)
        note(k, "skytale: %s failed after %d attempts: %s\n",
             KEY_UPLOAD_LABEL, KEY_UPLOAD_ATTEMPTS, k->last_error);
    return rc;
}

/* Record one POST's outcome on disk and in this run. A rejected upload
 * records nothing, since waiting does not cure it. */
static void record_outcome(const KeysLifecycle *k, const KeysBackoff *b, KeysUpload home,
                           KeysUploadEvent event) {
    if (event.kind == KEYS_UPLOAD_REJECTED) return;
    const KeysUpload next = keys_upload_step(home, event);
    keys_backoff_save(b, &next);
    *k->upload_run = next;
}

/* The hash is taken from the bytes just POSTed and stamped before any search. */
static void adopt_keys_hash(const KeysLifecycle *k, const uint8_t *body,
                            size_t len) {
    keys_lifecycle_hash_hex(body, len, k->keys_hash);
    k->deps.restamp(k->deps.ctx);
    char pk_path[KEYS_PATH_CAP];
    private_key_path(k, pk_path);
    KeysHashCache cache;
    keys_hash_cache_init(&cache, k->data_dir);
    keys_hash_cache_write(&cache, keys_hash_cache_fingerprint(pk_path), k->keys_hash);
}

/* A failed search may already carry its reason; keep it. */
static int verify_uploaded(const KeysLifecycle *k) {
    KeysVerify v = k->deps.verify(k->deps.ctx);
    if (v == KEYS_VERIFY_OK) return 0;
    if (v == KEYS_VERIFY_DECRYPT_FAILED || !k->last_error[0])
        (void)snprintf(k->last_error, k->last_error_cap,
                       "Key verification failed. Try: rm " PRIVATE_KEY_HINT " then restart.",
                       client_product_name(k->product));
    return -1;
}

static int upload(const KeysLifecycle *k, const KeysBackoff *b, KeysUpload home) {
    size_t len = 0;
    uint8_t *body = k->deps.serialize(&len);
    if (!body) return -1;

    char url[KEYS_PATH_CAP];
    (void)snprintf(url, sizeof(url), "%s/cache?uuid=%s", k->server_url, k->uuid);
    KeysReply reply = {0};
    int rc = post_with_retry(k, url, body, len, &reply);
    const KeysUploadEvent event = keys_upload_event_of(
        rc == 0, reply.http_code, reply.retry_after_s, k->deps.now(k->deps.ctx));
    record_outcome(k, b, home, event);
    if (rc == 0)
        adopt_keys_hash(k, body, len);
    else if (event.kind == KEYS_UPLOAD_RATE_REFUSED)
        keys_upload_quota_text(k->last_error, k->last_error_cap,
                               (uint64_t)event.retry_after_s);
    else
        server_error_message(reply.data, reply.len, reply.http_code,
                             "failed to send keys", k->product,
                             (ErrorSink){k->last_error, k->last_error_cap});
    free(body);
    free(reply.data);
    return rc;
}

/* The gate is read before serializing. Soon after an accepted upload the
 * server holds the keys, so only the probe runs. */
static int send_keys(const KeysLifecycle *k) {
    KeysBackoff backoff;
    keys_backoff_init(&backoff, k->data_dir);
    const KeysUpload home = keys_backoff_load(&backoff);
    const KeysUploadGate gate =
        keys_upload_gate(&home, k->upload_run, k->deps.now(k->deps.ctx));
    switch (gate.kind) {
    case KEYS_UPLOAD_MAY_SEND:
        if (upload(k, &backoff, home) != 0) return -1;
        return verify_uploaded(k);
    case KEYS_UPLOAD_VERIFY_ONLY:
        return verify_uploaded(k);
    case KEYS_UPLOAD_WAIT_UNHEALTHY:
    case KEYS_UPLOAD_WAIT_QUOTA:
        break;
    }
    explain_wait(k, &gate, backoff.marker_path);
    return -1;
}

/* The cached hash for this secret key, taken only when the egress pins it:
 * an unpinned header value aborts the process before the request leaves. */
static int cached_hash_the_pin_follows(const KeysLifecycle *k, const char *pk_path,
                                       char out[KEYS_HASH_HEX_LEN + 1]) {
    KeysHashCache cache;
    keys_hash_cache_init(&cache, k->data_dir);
    if (!keys_hash_cache_read(&cache, keys_hash_cache_fingerprint(pk_path), out))
        return 0;
    return k->deps.egress_pinned(out) || k->deps.egress_adopt(out);
}

/* Take a newer hash another process on this home uploaded for the same
 * secret key, instead of uploading again. */
static int adopt_peer_upload(const KeysLifecycle *k) {
    char pk_path[KEYS_PATH_CAP];
    private_key_path(k, pk_path);
    char cached[KEYS_HASH_HEX_LEN + 1];
    if (!cached_hash_the_pin_follows(k, pk_path, cached)
        || strcmp(cached, k->keys_hash) == 0)
        return 0;
    memcpy(k->keys_hash, cached, sizeof(cached));
    k->deps.restamp(k->deps.ctx);
    return 1;
}

int keys_lifecycle_send(KeysLifecycle k) {
    int lock = home_lock_acquire(k.data_dir);
    int rc = adopt_peer_upload(&k) ? 0 : send_keys(&k);
    home_lock_release(lock);
    return rc;
}

/* A key minted under another protocol major is dropped with its cached
 * hash, so both are regenerated. */
static void drop_stale_keys(const KeysLifecycle *k, const char *pk_path) {
    int stored = last_seen_protocol_major(k->data_dir);
    if (!stored || stored == SKYTALE_PROTOCOL_FMT_MAJOR) return;
    struct stat st;
    if (stat(pk_path, &st) == 0) {
        note(k, "skytale: protocol major changed since last run "
                "(was %d, now %d); regenerating private key.\n",
             stored, SKYTALE_PROTOCOL_FMT_MAJOR);
        (void)unlink(pk_path);
    }
    KeysHashCache cache;
    keys_hash_cache_init(&cache, k->data_dir);
    keys_hash_cache_clear(&cache);
}

static int send_or_report(const KeysLifecycle *k, char *err, size_t err_len) {
    if (send_keys(k) == 0) return 0;
    (void)snprintf(err, err_len, "Error: %s",
                   k->last_error[0] ? k->last_error
                                    : "failed to send keys (check network)");
    return -1;
}

/* Uploads before the first search unless the cached hash is one the egress pins. */
static int ensure_keys(const KeysLifecycle *k, char *err, size_t err_len) {
    char pk_path[KEYS_PATH_CAP];
    private_key_path(k, pk_path);
    drop_stale_keys(k, pk_path);

    int ensured = k->deps.crypto_ensure(k->data_dir);
    if (ensured != 0) {
        /* -2: the key file is unencrypted or failed its GCM tag. It is left
         * on disk for the user to inspect, never silently replaced. */
        (void)snprintf(err, err_len,
                       ensured == -2
                           ? "Error: " PRIVATE_KEY_HINT " is unencrypted or "
                             "failed its authentication check, and was left "
                             "in place. Try: rm it once you are satisfied it "
                             "was not tampered with, then " KEYS_RESTART_HINT
                           : "Error: computation key generation failed. "
                             "Try: rm " PRIVATE_KEY_HINT " then "
                             KEYS_RESTART_HINT,
                       client_product_name(k->product));
        return -1;
    }
    write_stored_protocol(k->data_dir);

    char cached[KEYS_HASH_HEX_LEN + 1];
    if (cached_hash_the_pin_follows(k, pk_path, cached))
        memcpy(k->keys_hash, cached, sizeof(cached));
    else if (send_or_report(k, err, err_len) != 0)
        return -1;

    k->deps.restamp(k->deps.ctx);
    return 0;
}

int keys_lifecycle_ensure(KeysLifecycle k, char *err, size_t err_len) {
    int lock = home_lock_acquire(k.data_dir);
    int rc = ensure_keys(&k, err, err_len);
    home_lock_release(lock);
    return rc;
}
