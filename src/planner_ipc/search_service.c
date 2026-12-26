#include "search_service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "search_status.h"
#include "xalloc.h"

typedef struct {
    int active;
    int posted;                 /* a transfer is on the wire for this slot */
    int ready;                  /* finished without a transfer; waiting to be handed back */
    uint32_t search_id;
    uint8_t *ct;
    CurlBuf resp;
    uint8_t status;
    char err[SEARCH_SERVICE_ERR_CAP];
} SearchSlot;

struct SearchService {
    SearchServiceDeps d;
    SearchSlot slots[SEARCH_SERVICE_SLOTS];
    int keys_ready;             /* ensure_keys passed since the service was idle */
    UsageNotice usage;
};

SearchService *search_service_new(const SearchServiceDeps *deps) {
    SearchService *s = xcalloc(1, sizeof(*s));
    s->d = *deps;
    return s;
}

static void release(SearchService *s, SearchSlot *slot) {
    if (slot->ct) s->d.free_sealed(s->d.ctx, slot->ct);
    free(slot->resp.data);
    memset(slot, 0, sizeof(*slot));
}

void search_service_free(SearchService *s) {
    if (!s) return;
    for (int i = 0; i < SEARCH_SERVICE_SLOTS; i++)
        if (s->slots[i].active) release(s, &s->slots[i]);
    free(s);
}

/* Finish the search with no transfer behind it. */
static void finish(SearchSlot *slot, uint8_t status, const char *why) {
    slot->status = status;
    (void)snprintf(slot->err, sizeof(slot->err), "%s", why);
    slot->ready = 1;
}

static void start(SearchService *s, int idx, const int64_t *sel) {
    SearchSlot *slot = &s->slots[idx];
    char err[SEARCH_SERVICE_ERR_CAP] = {0};
    size_t ct_len = 0;
    if (!s->keys_ready && s->d.ensure_keys(s->d.ctx, err, sizeof(err)) != 0) {
        finish(slot, PLANNER_SEARCH_NO_KEYS, err[0] ? err : "computation keys are not ready");
        return;
    }
    s->keys_ready = 1;
    slot->ct = s->d.seal(s->d.ctx, sel, VEC_LEN, &ct_len);
    if (!slot->ct) finish(slot, PLANNER_SEARCH_REFUSED, "selector could not be encrypted");
    else if (s->d.post(s->d.ctx, idx, slot->ct, ct_len, &slot->resp) == 0) slot->posted = 1;
    else finish(slot, PLANNER_SEARCH_FAILED, "");   /* never started: a reply with no status */
}

int search_service_submit(SearchService *s, uint32_t search_id, const int64_t *sel, uint32_t sel_len) {
    int idx = -1;
    for (int i = 0; i < SEARCH_SERVICE_SLOTS; i++) {
        if (s->slots[i].active && s->slots[i].search_id == search_id) return -2;
        if (!s->slots[i].active && idx < 0) idx = i;
    }
    if (idx < 0) return -1;
    SearchSlot *slot = &s->slots[idx];
    slot->active = 1;
    slot->search_id = search_id;
    if (sel_len != (uint32_t)VEC_LEN) finish(slot, PLANNER_SEARCH_REFUSED, "selector has the wrong length");
    else start(s, idx, sel);
    return 0;
}

int search_service_pending(const SearchService *s) {
    int n = 0;
    for (int i = 0; i < SEARCH_SERVICE_SLOTS; i++) n += s->slots[i].active;
    return n;
}

static void hand_back(SearchService *s, SearchSlot *slot) {
    release(s, slot);
    if (!search_service_pending(s)) s->keys_ready = 0;
}

/* The reply a transfer brought back: the page when it decrypts, else the
 * status and the start of the body, as the server sent them. */
static void report(SearchService *s, SearchSlot *slot, SearchServiceDone *out) {
    const long code = slot->resp.http_code;
    usage_notice_observe(&s->usage, &slot->resp.usage);
    if (code == USAGE_NOTICE_REFUSAL_STATUS)
        usage_notice_keep(&s->usage, slot->resp.data, slot->resp.len);
    out->http_code = (int32_t)code;
    out->retry_after_s = (int32_t)slot->resp.retry_after_s;
    const int answered = code >= SEARCH_STATUS_ANSWER_MIN && code < SEARCH_STATUS_ANSWER_END;
    if (answered && s->d.open(s->d.ctx, slot->resp.data, slot->resp.len, out->vec) == 0) {
        out->status = PLANNER_SEARCH_OK;
        return;
    }
    out->status = PLANNER_SEARCH_FAILED;
    if (answered || !slot->resp.data) return;
    out->body_len = slot->resp.len < sizeof(out->body) ? (uint32_t)slot->resp.len
                                                       : (uint32_t)sizeof(out->body);
    memcpy(out->body, slot->resp.data, out->body_len);
}

static int take_ready(SearchService *s, SearchServiceDone *out) {
    for (int i = 0; i < SEARCH_SERVICE_SLOTS; i++) {
        SearchSlot *slot = &s->slots[i];
        if (!slot->active || !slot->ready) continue;
        out->search_id = slot->search_id;
        out->status = slot->status;
        memcpy(out->err, slot->err, sizeof(out->err));
        hand_back(s, slot);
        return 1;
    }
    return 0;
}

int search_service_poll(SearchService *s, SearchServiceDone *out, long wait_ms) {
    out->http_code = out->retry_after_s = 0;
    out->body_len = 0;
    out->err[0] = '\0';
    if (take_ready(s, out)) return 1;
    int idx;
    if (s->d.inflight(s->d.ctx) <= 0 || !s->d.next(s->d.ctx, &idx, wait_ms)) return 0;
    if (idx < 0 || idx >= SEARCH_SERVICE_SLOTS || !s->slots[idx].posted) return 0;
    SearchSlot *slot = &s->slots[idx];
    out->search_id = slot->search_id;
    report(s, slot, out);
    hand_back(s, slot);
    return 1;
}

void search_service_drop_all(SearchService *s) {
    s->d.abandon(s->d.ctx);
    for (int i = 0; i < SEARCH_SERVICE_SLOTS; i++)
        if (s->slots[i].active) release(s, &s->slots[i]);
    s->keys_ready = 0;
}

int search_service_resend_keys(SearchService *s, char *err, size_t cap) {
    return s->d.resend_keys(s->d.ctx, err, cap);
}

const UsageNotice *search_service_usage(const SearchService *s) {
    return &s->usage;
}

void search_service_usage_reset(SearchService *s) {
    usage_notice_reset(&s->usage);
}
