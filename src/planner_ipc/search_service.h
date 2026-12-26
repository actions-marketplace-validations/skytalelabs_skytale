/* The host's search service: one selector in, one reply out. The planner names
 * a selector; the host encrypts it under your key, sends it once through the
 * egress, and reports what came back: the decrypted page, or the reply's
 * status and body. It never sends a selector twice. Searches run concurrently,
 * keyed by search_id. */
#ifndef SKYTALE_SEARCH_SERVICE_H
#define SKYTALE_SEARCH_SERVICE_H

#include <stddef.h>
#include <stdint.h>

#include "http_egress.h"
#include "planner_pipe.h"
#include "usage_notice.h"
#include "wire_shape.h"

#define SEARCH_SERVICE_SLOTS PLANNER_SEARCHES_IN_FLIGHT
#define SEARCH_SERVICE_ERR_CAP 512

typedef struct {
    /* Start `body` on `slot`, restamping the search identity first; its reply
     * lands in `resp`. The body outlives the transfer. 0 when on the wire. */
    int (*post)(void *ctx, int slot, const uint8_t *body, size_t len, CurlBuf *resp);
    /* 1 with *slot set when a transfer completed within about wait_ms. */
    int (*next)(void *ctx, int *slot, long wait_ms);
    int (*inflight)(void *ctx);
    /* Drop every transfer still in flight; reply bodies stay the service's. */
    void (*abandon)(void *ctx);
    /* Encrypt a selector under your key; NULL on failure. */
    uint8_t *(*seal)(void *ctx, const int64_t *sel, size_t len, size_t *out_len);
    void (*free_sealed)(void *ctx, uint8_t *ct);
    /* 0 with VEC_LEN values in vec; nonzero when the reply does not decrypt. */
    int (*open)(void *ctx, const uint8_t *ct, size_t len, int64_t *vec);
    /* 0 when the local keys are ready and uploaded; the user-facing
     * reason in err otherwise. */
    int (*ensure_keys)(void *ctx, char *err, size_t cap);
    /* 0 once the keys are uploaded again; else the refusal line the reply
     * carried in `err`, or "" when there is none. */
    int (*resend_keys)(void *ctx, char *err, size_t cap);
    void *ctx;
} SearchServiceDeps;

/* One finished search, ready to become a PLANNER_SEARCH_DONE. */
typedef struct {
    uint32_t search_id;
    uint8_t status;                 /* PlannerSearchStatus */
    int32_t http_code;
    int32_t retry_after_s;
    char err[SEARCH_SERVICE_ERR_CAP];  /* the host's own reason; "" when a reply came back */
    uint32_t body_len;
    uint8_t body[PLANNER_SEARCH_BODY_MAX];
    int64_t vec[VEC_LEN];           /* valid when status is PLANNER_SEARCH_OK */
} SearchServiceDone;

typedef struct SearchService SearchService;

SearchService *search_service_new(const SearchServiceDeps *deps);
void search_service_free(SearchService *s);

/* Encrypt and send a selector of `sel_len` values (VEC_LEN, else it is refused).
 * 0 when accepted (answered via search_service_poll), -1 when all slots are busy,
 * -2 when the search id is already in flight. */
int search_service_submit(SearchService *s, uint32_t search_id, const int64_t *sel, uint32_t sel_len);

/* Searches submitted and not yet handed back. */
int search_service_pending(const SearchService *s);

/* Advance the transfers for up to about wait_ms and hand back one finished
 * search in *out. 1 when *out is filled, else 0. */
int search_service_poll(SearchService *s, SearchServiceDone *out, long wait_ms);

/* Forget every search in flight: the call that wanted them is over. */
void search_service_drop_all(SearchService *s);

/* Upload the computation keys again. 0, or nonzero with the reason in `err`. */
int search_service_resend_keys(SearchService *s, char *err, size_t cap);

/* The allowance headers and any refused body since the last reset; the host
 * reads and resets it after each call. */
const UsageNotice *search_service_usage(const SearchService *s);
void search_service_usage_reset(SearchService *s);

#endif /* SKYTALE_SEARCH_SERVICE_H */
