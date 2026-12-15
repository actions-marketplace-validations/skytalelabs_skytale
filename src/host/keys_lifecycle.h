/* The computation key upload to /cache and the local key state behind it.
 * /hop names the upload by X-Keys-Hash, sha384(body)[:16] as 32 hex, taken
 * from the exact bytes POSTed. Network, crypto and clock are injected. */
#ifndef SKYTALE_KEYS_LIFECYCLE_H
#define SKYTALE_KEYS_LIFECYCLE_H

#include "backoff_delay.h"
#include "client_product.h"
#include "keys_hash_cache.h"
#include "keys_upload_state.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* One /cache response; http_code 0 is a transport failure. data is freed
 * here. retry_after_s is a 429's Retry-After, 0 when absent. */
typedef struct {
    uint8_t *data;
    size_t len;
    long http_code;
    long retry_after_s;
} KeysReply;

typedef enum {
    KEYS_VERIFY_OK = 0,
    KEYS_VERIFY_SEARCH_FAILED,
    KEYS_VERIFY_DECRYPT_FAILED,
} KeysVerify;

typedef struct {
    /* The /cache body, freed with free(); NULL on failure. */
    uint8_t *(*serialize)(size_t *len);
    /* 0 on a 2xx. Fills *reply either way. */
    int (*post)(void *ctx, const char *url, const uint8_t *body, size_t len,
                KeysReply *reply);
    /* Encrypt a probe request, search it, decrypt the reply. */
    KeysVerify (*verify)(void *ctx);
    /* Re-apply the search identity after keys_hash changed. */
    void (*restamp)(void *ctx);
    uint64_t (*now)(void *ctx);
    int (*crypto_ensure)(const char *data_dir);
    /* Nonzero when the egress pins X-Keys-Hash to exactly this hash. */
    int (*egress_pinned)(const char *keys_hash);
    /* Ask the egress to pin a hash another process on this home uploaded;
     * nonzero once it does. The egress aborts on an unpinned /hop header. */
    int (*egress_adopt)(const char *keys_hash);
    /* The wait before the retry; backoff_delay_usleep in the client. */
    void (*sleep_ms)(void *ctx, int ms);
    void *ctx;
} KeysDeps;

/* Passed by value; strings and buffers are borrowed. keys_hash is the
 * KEYS_HASH_HEX_LEN + 1 byte buffer the search identity reads. */
typedef struct {
    /* The record of this index's upload: the cached hash and the cooldown marker. */
    const char *data_dir;
    /* The secret key and the protocol it was minted under; data_dir when one index is served. */
    const char *key_dir;
    const char *server_url;
    const char *uuid;
    ClientProduct product;   /* whose config path and installer a 401/426 names */
    char *keys_hash;
    char *last_error;
    size_t last_error_cap;
    FILE *log;
    BackoffDelay *retry_delay;
    /* This run's upload state (keys_upload_state.h), caller-owned. */
    KeysUpload *upload_run;
    KeysDeps deps;
} KeysLifecycle;

/* The upload's log label and attempt count; each attempt resends the body. */
#define KEY_UPLOAD_LABEL "key upload"
#define KEY_UPLOAD_ATTEMPTS 2

/* sha384(body)[:16] as 32 lowercase hex plus the terminator. */
void keys_lifecycle_hash_hex(const uint8_t *body, size_t len,
                             char out[KEYS_HASH_HEX_LEN + 1]);

/* Under the home lock: adopt a hash another process cached,
 * else upload the computation keys unless the cooldown is running, then
 * verify with one probe. -1 with last_error set on failure. */
int keys_lifecycle_send(KeysLifecycle k);

/* Under the home lock: drop keys from another protocol major, load or
 * generate the secret key, and fill keys_hash from the cache or by uploading.
 * -1 with the message in err. */
int keys_lifecycle_ensure(KeysLifecycle k, char *err, size_t err_len);

#endif /* SKYTALE_KEYS_LIFECYCLE_H */
