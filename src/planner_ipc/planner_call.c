#include "planner_call.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SEARCHES_TICK_MS 20
#define SERVE_SEARCH_REFUSE_BUF 128

typedef struct {
    uint32_t call_id;
    uint32_t searches;              /* asked for so far */
    uint32_t rekeys;            /* key uploads asked for so far */
    int finished;
    uint32_t failed;            /* searches of this call reported without a page */
    int drifted;                /* the planner asked for the index to be loaded again */
    int closed;                 /* the planner's pipe closed under the call */
    Strbuf *out;
    char *err;
    size_t err_cap;
} CallState;

void planner_caller_init(PlannerCaller *c, PlannerLink *link, SearchService *searches) {
    memset(c, 0, sizeof(*c));
    c->link = link;
    c->searches = searches;
    c->search_cap = PLANNER_CALL_SEARCH_CAP;
}

static int refuse(CallState *st, const char *why) {
    (void)snprintf(st->err, st->err_cap, "%s", why);
    return -1;
}

static int answer_failed(const PlannerCaller *c, uint32_t search_id, const char *why) {
    PlannerSearchDone d = {.search_id = search_id, .status = PLANNER_SEARCH_REFUSED, .err = why};
    return planner_send_search_done(c->link->proc.to_planner, &d);
}

/* Take a search the planner asked for. -1 when the planner broke the rules. */
static int serve_search(PlannerCaller *c, CallState *st, uint32_t search_id, const int64_t *sel,
                     uint32_t sel_len) {
    if (st->searches >= c->search_cap) {
        char why[SERVE_SEARCH_REFUSE_BUF];
        (void)snprintf(why, sizeof(why), "search limit reached: one call may use %u searches",
                       (unsigned)c->search_cap);
        return answer_failed(c, search_id, why) == 0 ? 0 : refuse(st, "planner pipe write failed");
    }
    st->searches++;
    int rc = search_service_submit(c->searches, search_id, sel, sel_len);
    if (rc == -2) return refuse(st, "planner reused a search id that is still in flight");
    if (rc == -1 && answer_failed(c, search_id, "too many searches in flight") != 0)
        return refuse(st, "planner pipe write failed");
    return 0;
}

static int send_done(PlannerCaller *c, CallState *st, const SearchServiceDone *h) {
    st->failed += h->status == PLANNER_SEARCH_FAILED;
    PlannerSearchDone d = {
        .search_id = h->search_id, .status = h->status, .http_code = h->http_code,
        .retry_after_s = h->retry_after_s, .err = h->err,
        .body_len = h->body_len, .body = h->body,
        .vec_len = h->status == PLANNER_SEARCH_OK ? (uint32_t)VEC_LEN : 0,
        .vec = h->status == PLANNER_SEARCH_OK ? h->vec : NULL,
    };
    return planner_send_search_done(c->link->proc.to_planner, &d) == 0
               ? 0 : refuse(st, "planner pipe write failed");
}

static int take_result(CallState *st, const PlannerFrame *f) {
    PlannerResult r;
    if (planner_parse_result(f, &r) != 0) return refuse(st, "planner sent a malformed result");
    if (r.call_id != st->call_id) return refuse(st, "planner answered a different call");
    sb_add(st->out, r.response, r.response_len);
    st->finished = 1;
    return 0;
}

/* Upload the keys again for the planner, a bounded number of times a call. */
static int serve_rekey(PlannerCaller *c, CallState *st) {
    char why[SEARCH_SERVICE_ERR_CAP] = "key upload limit reached for this call";
    int rc = -1;
    if (st->rekeys < PLANNER_CALL_REKEY_CAP) {
        st->rekeys++;
        why[0] = '\0';
        rc = search_service_resend_keys(c->searches, why, sizeof(why));
    }
    return planner_send_rekey_done(c->link->proc.to_planner, rc, why) == 0
               ? 0 : refuse(st, "planner pipe write failed");
}

/* The index is not reloaded under a running call, so a RELOAD ends it. It is
 * taken only after a search of this call failed: none can be owed from before it. */
static int take_reload(CallState *st) {
    st->drifted = 1;
    return refuse(st, "the index changed during this call");
}

static int handle_frame(PlannerCaller *c, CallState *st, const PlannerFrame *f) {
    if (f->type == PLANNER_RESULT) return take_result(st, f);
    if (f->type == PLANNER_REKEY && f->len == 0) return serve_rekey(c, st);
    if (f->type == PLANNER_RELOAD && f->len == 0 && st->failed > 0) return take_reload(st);
    PlannerSearch h;
    if (f->type != PLANNER_SEARCH || planner_parse_search(f, &h) != 0)
        return refuse(st, "planner sent a frame it should not have");
    return serve_search(c, st, h.search_id, h.sel, h.sel_len);
}

static int serve_queued(PlannerCaller *c, CallState *st) {
    QueuedSearch q;
    while (planner_link_take_queued(c->link, &q)) {
        int rc = serve_search(c, st, q.search_id, q.sel, q.sel_len);
        free(q.sel);
        if (rc != 0) return rc;
    }
    return 0;
}

/* The planner's next frame if one arrives within timeout_ms. */
static int read_one(PlannerCaller *c, CallState *st, int timeout_ms) {
    PlannerFrame f;
    int got = planner_link_next_frame(c->link, &f, timeout_ms);
    if (got < 0) {
        st->closed = 1;
        return refuse(st, "planner stopped responding");
    }
    if (got == 0) return 0;
    int rc = handle_frame(c, st, &f);
    planner_frame_free(&f);
    return rc;
}

/* One turn: the planner's next frame if it has one, then a tick of the
 * transfers, answering whatever settled. */
static int step(PlannerCaller *c, CallState *st, SearchServiceDone *done) {
    if (serve_queued(c, st) != 0) return -1;
    int busy = search_service_pending(c->searches) > 0;
    if (read_one(c, st, busy ? 0 : -1) != 0) return -1;
    if (st->finished) return 0;
    while (search_service_pending(c->searches) > 0 &&
           search_service_poll(c->searches, done, SEARCHES_TICK_MS))
        if (send_done(c, st, done) != 0) return -1;
    return 0;
}

static int run_call(PlannerCaller *c, CallState *st, const PlannerCallRequest *req) {
    st->err[0] = '\0';
    if (!c->link->alive) return refuse(st, "the planner is not running");
    SearchServiceDone done;
    int rc = planner_send_call(c->link->proc.to_planner, st->call_id, req->update_pending,
                               req->line, (uint32_t)req->len) == 0
                 ? 0 : refuse(st, "planner pipe write failed");
    while (rc == 0 && !st->finished) rc = step(c, st, &done);
    search_service_drop_all(c->searches);
    if (rc != 0) {
        st->out->len = 0;
        /* A planner whose call failed answers nothing further. */
        planner_link_stop(c->link);
        if (st->closed) planner_exit_append(&c->link->last_exit, st->err, st->err_cap);
    }
    return rc;
}

PlannerCallOutcome planner_caller_call(PlannerCaller *c, const PlannerCallRequest *req,
                                       const PlannerCallReply *reply) {
    CallState st = {.call_id = ++c->next_call_id, .out = reply->out, .err = reply->err,
                    .err_cap = reply->err_cap};
    if (run_call(c, &st, req) == 0) return PLANNER_CALL_ANSWERED;
    return st.drifted ? PLANNER_CALL_SNAPSHOT_CHANGED : PLANNER_CALL_FAULT;
}
