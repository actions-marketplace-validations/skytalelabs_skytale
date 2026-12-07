/* Cache of X-Keys-Hash, keyed by a fingerprint of the secret key file, so a
 * relaunch skips re-serializing the computation keys. A missing or bad
 * entry leads to a fresh key upload. */
#ifndef KEYS_HASH_CACHE_H
#define KEYS_HASH_CACHE_H

#include <stdint.h>

#define KEYS_HASH_HEX_LEN 32

typedef struct {
    char path[600];
} KeysHashCache;

void keys_hash_cache_init(KeysHashCache *c, const char *data_dir);

/* FNV-1a over the first 4KB of the file; 0 when it cannot be opened. */
uint32_t keys_hash_cache_fingerprint(const char *pk_path);

/* Copies the 32-hex hash into `out` (33 bytes) and returns 1 when a valid
 * entry exists for `pk_fnv`; otherwise 0, `out` untouched. */
int keys_hash_cache_read(const KeysHashCache *c, uint32_t pk_fnv, char *out);

void keys_hash_cache_write(const KeysHashCache *c, uint32_t pk_fnv, const char *hash_hex);
int keys_hash_cache_exists(const KeysHashCache *c);
void keys_hash_cache_clear(const KeysHashCache *c);

#endif
