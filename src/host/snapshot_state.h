/* The server's snapshot as last fetched: its hash, the warmup's sha384 and
 * size, the id, provenance, and the warmup's AES key (memory only). Copies
 * go through the lock so a concurrent update cannot tear the hash. */
#ifndef SNAPSHOT_STATE_H
#define SNAPSHOT_STATE_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "snapshot_body.h"

#define SNAPSHOT_SHORT_LEN 16
#define SNAPSHOT_KEY_LEN 32

typedef struct {
    char hash[SNAPSHOT_HASH_LEN + 1];
    char warmup_sha384[SNAPSHOT_HASH_LEN + 1];
    /* The published warmup size, 0 when unpublished. The egress refuses a
     * Range offset above it, so a longer partial download restarts. */
    long long warmup_size;
    char id[SNAPSHOT_ID_CAP];
    uint8_t warmup_key[SNAPSHOT_KEY_LEN];
    int has_warmup_key;
    char source_digest[SNAPSHOT_SOURCE_CAP];
    char source_pulled_at[SNAPSHOT_SOURCE_CAP];
} SnapshotInfo;

/* The advisory data behind the served snapshot: id, content digest, and
 * fetch time; "" when unpublished. Shown by the info tool. */
typedef struct {
    char id[SNAPSHOT_ID_CAP];
    char digest[SNAPSHOT_SOURCE_CAP];
    char pulled_at[SNAPSHOT_SOURCE_CAP];
} SnapshotProvenance;

/* Parses a /snapshot body with the same parser the egress uses. 0 with both
 * hashes filled, -1 when either is missing or not 96 hex; invalid optional
 * fields are left empty. */
int snapshot_info_parse(const char *body, size_t len, SnapshotInfo *out);

typedef struct {
    pthread_mutex_t lock;
    SnapshotInfo info;
} SnapshotState;

#define SNAPSHOT_STATE_INIT \
    { PTHREAD_MUTEX_INITIALIZER, { {0}, {0}, 0, {0}, {0}, 0, {0}, {0} } }

void snapshot_state_set(SnapshotState *s, const SnapshotInfo *info);

/* Each copy returns 1 when a snapshot has been fetched, 0 when empty. */
int snapshot_state_short_copy(SnapshotState *s, char out[SNAPSHOT_SHORT_LEN + 1]);
int snapshot_state_hash_copy(SnapshotState *s, char out[SNAPSHOT_HASH_LEN + 1]);
int snapshot_state_id_copy(SnapshotState *s, char *out, size_t out_len);
void snapshot_state_warmup_sha384_copy(SnapshotState *s, char out[SNAPSHOT_HASH_LEN + 1]);
/* The published warmup byte count, 0 when no snapshot published one. */
long long snapshot_state_warmup_size(SnapshotState *s);
/* 1 with the key copied out when the last /snapshot carried one, else 0. */
int snapshot_state_warmup_key_copy(SnapshotState *s, uint8_t out[SNAPSHOT_KEY_LEN]);
/* The data behind the served index, 1 when a snapshot has been fetched. */
int snapshot_state_provenance_copy(SnapshotState *s, SnapshotProvenance *out);

/* <data_dir>/warmup_<short>.bin, <short> the head of the warmup's own digest;
 * with no snapshot it is empty and callers reject the path. */
void snapshot_state_warmup_path(SnapshotState *s, const char *data_dir,
                                char *out, size_t out_len);

#endif
