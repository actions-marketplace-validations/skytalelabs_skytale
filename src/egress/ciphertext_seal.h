/*
 * Proof at send time that an outbound body is unmodified output of this
 * machine's encryptor. Registration needs a random token only encryption.cpp
 * holds, armed once before main(); later arms are refused. Each slot stores an
 * HMAC-SHA256 under that token, so altered or foreign bytes never match.
 * Query ciphertext and the computation-key upload use separate registries.
 * What ct_encode puts in a ciphertext is checked by reading ct_transport.cpp.
 */
#ifndef SKYTALE_CIPHERTEXT_SEAL_H
#define SKYTALE_CIPHERTEXT_SEAL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Must exceed the largest set of live request bodies, or a live body is
 * evicted and its retry refused. The oldest is overwritten only when full. */
#define SEAL_SLOTS 48
#define SEAL_TOKEN_LEN 32
/* HMAC-SHA256 length; ciphertext_seal.c asserts it equals SHA256_DIGEST_LENGTH. */
#define SEAL_MAC_LEN 32

typedef struct {
    const uint8_t *buf;
    size_t len;
    uint8_t mac[SEAL_MAC_LEN];
    int used;
} SealSlot;

typedef struct {
    SealSlot slots[SEAL_SLOTS];
    int next;
} SealRegistry;

/* The registries live with the token their HMACs are keyed under. */
typedef struct {
    uint8_t token[SEAL_TOKEN_LEN];
    int armed;
    size_t expected_len;
    SealRegistry sealed;          /* query ciphertext */
    SealRegistry public_upload;   /* computation-key upload */
} SealState;

/* The unarmed state. */
#define SEAL_STATE_INIT {0}

/* The process-wide functions below wrap these over one private instance. */
int seal_state_arm(SealState *s, const uint8_t token[SEAL_TOKEN_LEN]);
void seal_state_register(SealState *s, const uint8_t *buf, size_t len,
                         const uint8_t token[SEAL_TOKEN_LEN]);
void seal_state_register_public(SealState *s, const uint8_t *buf, size_t len,
                                const uint8_t token[SEAL_TOKEN_LEN]);
void seal_state_release(SealState *s, const uint8_t *buf);
int seal_state_matches(const SealState *s, const uint8_t *buf, size_t len);
int seal_state_matches_public(const SealState *s, const uint8_t *buf, size_t len);
size_t seal_state_expected_len(const SealState *s);

/* 1 if this call armed the seal; 0 if already armed. encryption.cpp arms it
 * before main(), so every other caller gets 0. */
int seal_arm(const uint8_t token[SEAL_TOKEN_LEN]);

/* Register a query ciphertext. No-op unless the token matches. */
void seal_register(const uint8_t *buf, size_t len,
                   const uint8_t token[SEAL_TOKEN_LEN]);

/* Register the computation-key upload. Same token rule. */
void seal_register_public(const uint8_t *buf, size_t len,
                          const uint8_t token[SEAL_TOKEN_LEN]);

/* Drop `buf` from both registries before it is freed. Needs no token: it can
 * only make the egress refuse a body, never admit one. */
void seal_release(const uint8_t *buf);

/* 1 if buf/len is a registered query ciphertext, unchanged. */
int seal_matches(const uint8_t *buf, size_t len);

/* 1 if buf/len is the registered computation-key upload, unchanged. */
int seal_matches_public(const uint8_t *buf, size_t len);

/* Query ciphertext has a fixed size, set by the first registration; a body
 * of another length carries something extra. */
size_t seal_expected_len(void);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_CIPHERTEXT_SEAL_H */
