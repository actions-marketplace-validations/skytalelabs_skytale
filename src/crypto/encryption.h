/* The OpenFHE wrapper. Every entry takes and returns byte buffers. */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Generate keys and save them to data_dir. Returns 0 on success, -1 on failure. */
int skytale_crypto_setup(const char* data_dir);

/* BFV-encrypt len (2 * slot_count) values. Caller frees the result. */
uint8_t* skytale_encrypt(const int64_t* plaintext, size_t len, size_t* out_len);

/* Fills 2 * slot_count values. Returns 0; -1 no context or wrong out_len,
 * -2 undecodable bytes, -3 decryption failed. */
int skytale_decrypt(const uint8_t* ct_bytes, size_t ct_len, int64_t* output, size_t out_len);

/* The computation-key upload body. Caller frees the result. */
uint8_t* skytale_serialize_eval_keys(size_t* out_len);

#ifdef __cplusplus
}
#endif
