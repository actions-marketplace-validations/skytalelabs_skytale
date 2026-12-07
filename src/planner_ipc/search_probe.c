#include "search_probe.h"

#include <stdlib.h>

#include "encryption.h"
#include "key_serialization.h"
#include "wire_shape.h"

SearchProbe search_probe(const int64_t *sel, SearchProbeFetch fetch, void *ctx) {
    size_t ea_len = 0;
    uint8_t *ea = skytale_encrypt(sel, VEC_LEN, &ea_len);
    if (!ea) return SEARCH_PROBE_ENCRYPT;
    uint8_t *ct = NULL;
    size_t ct_len = 0;
    int search_rc = fetch(ctx, ea, ea_len, &ct, &ct_len);
    skytale_free_bytes(ea);
    if (search_rc != 0 || !ct) {
        free(ct);
        return SEARCH_PROBE_NETWORK;
    }
    int64_t d[VEC_LEN];
    int dec_rc = skytale_decrypt(ct, ct_len, d, VEC_LEN);
    free(ct);
    return dec_rc != 0 ? SEARCH_PROBE_DECRYPT : SEARCH_PROBE_OK;
}
