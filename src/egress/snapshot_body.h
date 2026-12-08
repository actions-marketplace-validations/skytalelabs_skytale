/* The one parser of a /snapshot reply, shared by the egress pins and the
 * client's snapshot state so both accept or reject a reply together. A
 * reply is accepted only when snapshot_sha384 and warmup_sha384 are exactly
 * 96 hex characters; no other field can make it acceptable.
 */
#ifndef SKYTALE_SNAPSHOT_BODY_H
#define SKYTALE_SNAPSHOT_BODY_H

#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Hex digits of a SHA-384, and of the AES-256 warmup key. */
#define SNAPSHOT_HASH_LEN 96
#define SNAPSHOT_WARMUP_KEY_HEX 64
#define SNAPSHOT_ID_CAP 48
/* The longest id the published ledger admits. */
#define SNAPSHOT_LEDGER_ID_MAX 63
/* A longer `source` value reads as absent. */
#define SNAPSHOT_SOURCE_CAP 48

/* hash, warmup_sha384 and warmup_key point into the caller's body, are not
 * NUL-terminated, and are valid only while the body is. */
typedef struct {
    char id[SNAPSHOT_ID_CAP];   /* "" when absent or SNAPSHOT_ID_CAP or longer */
    const char *hash;
    const char *warmup_sha384;
    const char *warmup_key;     /* NULL when the reply carries no key */
    long long warmup_size;      /* 0 when absent: no Range resume ceiling */
    /* Provenance of the data behind the index; "" when absent. */
    char source_digest[SNAPSHOT_SOURCE_CAP];
    char source_pulled_at[SNAPSHOT_SOURCE_CAP];
} SnapshotBody;

static inline const char *snapshot_body_find(const char *hay, size_t hlen,
                                             const char *needle) {
    size_t nlen = strlen(needle);
    for (size_t i = 0; nlen <= hlen && i + nlen <= hlen; i++)
        if (memcmp(hay + i, needle, nlen) == 0) return hay + i;
    return NULL;
}

/* The quoted value of `"<field>":"` when it is exactly `digits` hex chars. */
static inline const char *snapshot_body_hex(const char *body, size_t len,
                                            const char *field, int digits) {
    char needle[64];
    (void)snprintf(needle, sizeof(needle), "\"%s\":\"", field);
    const char *p = snapshot_body_find(body, len, needle);
    if (!p) return NULL;
    p += strlen(needle);
    const char *end = body + len;
    const char *q = memchr(p, '"', (size_t)(end - p));
    if (!q || (q - p) != digits) return NULL;
    for (int i = 0; i < digits; i++) {
        char c = p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return NULL;
    }
    return p;
}

/* The quoted value of `"<field>":"` into out, or "" when absent or too long. */
static inline void snapshot_body_str(const char *body, size_t len,
                                     const char *field, char *out, size_t cap) {
    char needle[64];
    (void)snprintf(needle, sizeof(needle), "\"%s\":\"", field);
    memset(out, 0, cap);
    const char *p = snapshot_body_find(body, len, needle);
    if (!p) return;
    p += strlen(needle);
    const char *end = body + len;
    const char *q = memchr(p, '"', (size_t)(end - p));
    if (q && (size_t)(q - p) < cap) memcpy(out, p, (size_t)(q - p));
}

static inline int snapshot_body_id_char(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* One alnum then up to SNAPSHOT_LEDGER_ID_MAX - 1 of [A-Za-z0-9_.-]. The id
 * comes from the server and goes into a header, a URL and a file name. */
static inline int snapshot_body_id_ok(const char *id) {
    if (!id || !snapshot_body_id_char(id[0])) return 0;
    size_t n = strlen(id);
    if (n > SNAPSHOT_LEDGER_ID_MAX) return 0;
    for (size_t i = 1; i < n; i++)
        if (!snapshot_body_id_char(id[i]) && !strchr("_.-", id[i])) return 0;
    return 1;
}

/* "" when the reply's id fails that shape. */
static inline void snapshot_body_id(const char *body, size_t len,
                                    char out[SNAPSHOT_ID_CAP]) {
    snapshot_body_str(body, len, "snapshot_id", out, SNAPSHOT_ID_CAP);
    if (!snapshot_body_id_ok(out)) memset(out, 0, SNAPSHOT_ID_CAP);
}

/* `"warmup_size":` as a number, or 0 when absent or over 18 digits. */
static inline long long snapshot_body_warmup_size(const char *body, size_t len) {
    static const char needle[] = "\"warmup_size\":";
    const char *p = snapshot_body_find(body, len, needle);
    if (!p) return 0;
    p += strlen(needle);
    const char *end = body + len;
    size_t n = 0;
    while (p + n < end && p[n] >= '0' && p[n] <= '9') n++;
    if (n == 0 || n > 18) return 0;
    long long size = 0;
    for (size_t i = 0; i < n; i++) size = size * 10 + (p[i] - '0');
    return size;
}

/* 0 with *out filled, or -1 when the body is not a snapshot reply. */
static inline int snapshot_body_parse(const char *body, size_t len,
                                      SnapshotBody *out) {
    const char *hash = snapshot_body_hex(body, len, "snapshot_sha384", SNAPSHOT_HASH_LEN);
    const char *warmup = snapshot_body_hex(body, len, "warmup_sha384", SNAPSHOT_HASH_LEN);
    if (!hash || !warmup) return -1;
    out->hash = hash;
    out->warmup_sha384 = warmup;
    out->warmup_key = snapshot_body_hex(body, len, "warmup_key", SNAPSHOT_WARMUP_KEY_HEX);
    out->warmup_size = snapshot_body_warmup_size(body, len);
    snapshot_body_id(body, len, out->id);
    snapshot_body_str(body, len, "content_digest", out->source_digest,
                      SNAPSHOT_SOURCE_CAP);
    snapshot_body_str(body, len, "pulled_at", out->source_pulled_at,
                      SNAPSHOT_SOURCE_CAP);
    return 0;
}

#endif
