/* The key check's round trip: encrypt a prebuilt selector (planner_pipe.h), post it
 * once over the caller's fetch, and decrypt the answer. */
#ifndef SKYTALE_SEARCH_PROBE_H
#define SKYTALE_SEARCH_PROBE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    SEARCH_PROBE_OK = 0,
    SEARCH_PROBE_ENCRYPT,   /* the selector could not be encrypted */
    SEARCH_PROBE_NETWORK,   /* the fetch refused, or answered with nothing */
    SEARCH_PROBE_DECRYPT,   /* the answer came back and did not decrypt */
} SearchProbe;

/* One POST of an encrypted selector: 0 with *out malloc'd for the caller, else nonzero. */
typedef int (*SearchProbeFetch)(void *ctx, const uint8_t *ct, size_t ct_len,
                             uint8_t **out, size_t *out_len);

/* Round trip `sel` (VEC_LEN values) over `fetch`. */
SearchProbe search_probe(const int64_t *sel, SearchProbeFetch fetch, void *ctx);

#endif /* SKYTALE_SEARCH_PROBE_H */
