/* The host's transport and the callables that bind its modules together;
 * nothing here decides what to search. */
#include "skytale_host_net.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ciphertext_seal.h"
#include "client_request.h"
#include "client_product.h"
#include "crypto_pack.h"
#include "egress_pins.h"
#include "encryption.h"
#include "search_probe.h"
#include "http_egress.h"
#include "install_uuid.h"
#include "key_serialization.h"
#include "slow_transfer.h"
#include "feedback_tool.h"
#include "news_host_tool.h"
#include "usage_tool.h"
#include "xalloc.h"

#define PRODUCT CLIENT_PRODUCT_SKYTALE

const char *skytale_host_version(void) {
    return SKYTALE_VERSION;
}

long skytale_host_now_ms(void *ctx) {
    (void)ctx;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void post_headers(HdrSet *hdrs, const ClientIdentity *id) {
    hdr_reset(hdrs);
    hdr_addf(hdrs, "Content-Type: application/msgpack");
    search_auth_headers_for(hdrs, id->api_key, id->index);
    hdr_addf(hdrs, "X-Client-Version: %s", SKYTALE_VERSION);
}

static int upload_xferinfo_cb(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
                              curl_off_t ultotal, curl_off_t ulnow) {
    (void)dltotal; (void)dlnow;
    slow_transfer_tick((SlowTransfer *)clientp, (long long)ulnow, (long long)ultotal);
    return 0;
}

/* The /cache upload of the computation keys: large, so it reports progress
 * and runs with no timeout (a cap would abort it mid-POST). */
static int keys_post(void *ctx, const char *url, const uint8_t *body, size_t len,
                     KeysReply *reply) {
    SkytaleHost *h = ctx;
    HdrSet hdrs;
    post_headers(&hdrs, &h->identity);
    SlowTransfer prog;
    slow_transfer_init(&prog, KEY_UPLOAD_LABEL, 0, SLOW_TRANSFER_REPORT_STEP, h->err);
    EgressRequest req = {0};
    req.url = url;
    req.headers = hdrs.ptr;
    req.body = body;
    req.body_len = len;
    req.body_kind = EGRESS_BODY_PUBLIC;
    req.timeout_s = 0;
    int large = len > (size_t)SLOW_TRANSFER_MIN_BYTES;
    if (large) {
        req.progress_cb = upload_xferinfo_cb;
        req.progress_data = &prog;
    }
    CurlBuf resp;
    CURLcode res = h->perform(&req, &resp);
    if (res == CURLE_OK && large)
        slow_transfer_finish(&prog, (long long)len);
    else if (res != CURLE_OK)
        (void)snprintf(h->last_error, sizeof(h->last_error), "%s", egress_strerror(res));
    reply->data = resp.data;
    reply->len = resp.len;
    reply->http_code = resp.http_code;
    reply->retry_after_s = resp.retry_after_s;
    if (resp.oom) {
        (void)snprintf(h->last_error, sizeof(h->last_error), "Out of memory buffering response");
        return -1;
    }
    return res == CURLE_OK && resp.http_code >= 200 && resp.http_code < 300 ? 0 : -1;
}

static int get_authed(void *ctx, const char *url, CurlBuf *resp, long timeout) {
    SkytaleHost *h = ctx;
    HdrSet hdrs;
    hdr_reset(&hdrs);
    search_auth_headers_for(&hdrs, h->identity.api_key, h->identity.index);
    EgressRequest req = {0};
    req.url = url;
    req.headers = hdrs.ptr;
    req.timeout_s = timeout;
    CURLcode res = h->perform(&req, resp);
    if (resp->oom)
        (void)snprintf(h->last_error, sizeof(h->last_error), "Out of memory buffering response");
    /* The body is kept on failure and the caller frees it: a refusal's
     * reason is in its body (usage_notice.h). */
    if (resp->oom || res != CURLE_OK || resp->http_code < 200 || resp->http_code >= 300)
        return -1;
    return 0;
}

/* get_authed, tried once more when the first try got no answer from the
 * server (server_probe.h). Only for a GET that is safe to repeat; a run
 * that sends nothing is refused the same way twice. */
static int get_retried(SkytaleHost *h, const char *url, CurlBuf *resp, long timeout) {
    const int rc = get_authed(h, url, resp, timeout);
    if (rc == 0 || h->offline || !server_probe_worth_retrying(resp->http_code)) return rc;
    (void)fprintf(h->err, "skytale: request failed (HTTP %ld); trying once more\n",
                  resp->http_code);
    free(resp->data);
    backoff_delay_sleep(&h->backoff, 0);
    return get_authed(h, url, resp, timeout);
}

/* No credential rides this GET: the record is public, fetchable by anyone,
 * and the key that verifies it is compiled in. */
#define LEDGER_FETCH_TIMEOUT_S 5
#define HTTP_OK_FIRST 200
#define HTTP_OK_END 300

static int ledger_fetch(void *ctx, const char *url, uint8_t **body, size_t *len) {
    SkytaleHost *h = ctx;
    EgressRequest req = {0};
    req.url = url;
    req.timeout_s = LEDGER_FETCH_TIMEOUT_S;
    CurlBuf resp;
    CURLcode res = h->perform(&req, &resp);
    if (res != CURLE_OK || resp.http_code < HTTP_OK_FIRST || resp.http_code >= HTTP_OK_END || !resp.data) {
        curlbuf_free(&resp);
        return -1;
    }
    *body = resp.data;
    *len = resp.len;
    return 0;
}

SnapshotLedgerVerdict skytale_host_check_ledger(SkytaleHost *h) {
    char id[SNAPSHOT_ID_CAP], hash[SNAPSHOT_HASH_LEN + 1];
    if (h->offline || !snapshot_state_id_copy(&h->snapshot, id, sizeof(id)) ||
        !snapshot_state_hash_copy(&h->snapshot, hash))
        return SNAPSHOT_LEDGER_UNCHECKED;
    const SnapshotLedgerDeps deps = {ledger_fetch, h, h->snapshot_pubkey};
    return snapshot_ledger_check(&deps, id, hash);
}

/* The allowance read: the shared route url over this host's transport. */
static int usage_fetch(void *ctx, CurlBuf *resp) {
    SkytaleHost *h = ctx;
    char url[600];
    usage_tool_route_url(url, sizeof(url), h->identity.server_url);
    return get_retried(h, url, resp, 10);
}

#define FEEDBACK_URL_CAP 600
#define FEEDBACK_TIMEOUT_S 10
#define HTTP_STATUS_CLASS 100

/* The one plaintext body this host sends, declared as such so egress holds
 * it to the feedback route and its cap. */
static int feedback_post(void *ctx, const uint8_t *body, size_t len, CurlBuf *resp) {
    SkytaleHost *h = ctx;
    char url[FEEDBACK_URL_CAP];
    feedback_tool_route_url(url, sizeof(url), h->identity.server_url);
    HdrSet hdrs;
    hdr_reset(&hdrs);
    hdr_addf(&hdrs, "Content-Type: application/json");
    search_auth_headers(&hdrs, h->identity.api_key);
    EgressRequest req = {0};
    req.url = url;
    req.headers = hdrs.ptr;
    req.body = body;
    req.body_len = len;
    req.body_kind = EGRESS_BODY_FEEDBACK;
    req.timeout_s = FEEDBACK_TIMEOUT_S;
    CURLcode res = h->perform(&req, resp);
    if (res != CURLE_OK)
        (void)snprintf(h->last_error, sizeof(h->last_error), "%s", egress_strerror(res));
    return res == CURLE_OK && resp->http_code / HTTP_STATUS_CLASS == 2 ? 0 : -1;
}

int skytale_host_tool_claims(JsonStr name) {
    return usage_tool_claims(name) || feedback_tool_claims(name) || news_host_tool_claims(name);
}

static int news_forward(void *ctx, const char *line, size_t len, Strbuf *out, char *err,
                        size_t err_cap) {
    const PlannerCallRequest req = {line, len, 0};
    const PlannerCallReply reply = {out, err, err_cap};
    return skytale_host_call(ctx, &req, &reply);
}

/* news: the news index's own host, started by the first call, then its index. */
static void host_news_tool(SkytaleHost *h, JsonRpcReq *req, Strbuf *out) {
    SkytaleHost *news = skytale_host_news(h);
    if (!news) {
        mcp_error_text_result(out, req->id, "The news search could not start.");
    } else if (skytale_host_require_index(news) != 0) {
        mcp_text_result(out, req->id, news->index_error, strlen(news->index_error));
    } else {
        const NewsHostToolDeps deps = {.forward = news_forward, .ctx = news};
        handle_news_host_tool(req, out, &deps);
    }
}

void skytale_host_tool(void *ctx, JsonRpcReq *req, Strbuf *out) {
    SkytaleHost *h = ctx;
    if (news_host_tool_claims(req->param_name)) host_news_tool(h, req, out);
    else if (feedback_tool_claims(req->param_name)) handle_feedback_tool(req, out, &h->feedback);
    else handle_usage_tool(req, out, &h->usage);
}

/* /up answers "can we reach the server, and does it take this key?"; the
 * verdict tells a refused key apart from an unreachable server. */
ServerProbe skytale_host_probe_up(void *ctx) {
    SkytaleHost *h = ctx;
    char url[600];
    (void)snprintf(url, sizeof(url), "%s/up", h->identity.server_url);
    CurlBuf resp;
    int rc = get_retried(h, url, &resp, 5);
    long code = resp.http_code;
    int answered = rc == 0 && resp.data != NULL;
    free(resp.data);
    return server_probe_verdict(answered, code);
}

const int64_t *skytale_host_check_selector(const SkytaleHost *h) {
    return h->link.keys_check_sel;
}

static int search_fetch(void *ctx, const uint8_t *ct, size_t ct_len, uint8_t **out,
                     size_t *out_len) {
    return search_transport_fetch((SearchTransport *)ctx, ct, ct_len, out, out_len);
}

/* The key check's search. With no selector loaded yet there is nothing to ask,
 * which reads as OK. */
static KeysVerify verify_keys(void *ctx) {
    SkytaleHost *h = ctx;
    const int64_t *sel = skytale_host_check_selector(h);
    if (!sel) return KEYS_VERIFY_OK;
    const SearchProbe r = search_probe(sel, search_fetch, &h->search);
    if (r == SEARCH_PROBE_NETWORK) return KEYS_VERIFY_SEARCH_FAILED;
    return r == SEARCH_PROBE_DECRYPT ? KEYS_VERIFY_DECRYPT_FAILED : KEYS_VERIFY_OK;
}

static void restamp_search(void *ctx) {
    search_transport_restamp(&((SkytaleHost *)ctx)->search);
}

static uint64_t wall_clock(void *ctx) {
    (void)ctx;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec;
}

KeysLifecycle skytale_host_keys(SkytaleHost *h) {
    KeysLifecycle k = {
        .data_dir = h->identity.data_dir, .key_dir = h->identity.key_dir,
        .server_url = h->identity.server_url,
        .uuid = h->identity.uuid, .product = PRODUCT, .keys_hash = h->identity.keys_hash,
        .last_error = h->last_error, .last_error_cap = sizeof(h->last_error),
        .log = h->err, .retry_delay = &h->backoff,
        .upload_run = &h->identity.key_upload,
        .deps = {.serialize = skytale_serialize_eval_keys, .post = keys_post,
                 .verify = verify_keys, .restamp = restamp_search, .now = wall_clock,
                 .crypto_ensure = skytale_crypto_ensure,
                 .egress_pinned = h->beside ? egress_second_pins_keys_hash : egress_pins_keys_hash,
                 .egress_adopt = h->beside ? egress_second_adopt_keys_hash : egress_adopt_keys_hash,
                 .sleep_ms = backoff_delay_usleep, .ctx = h},
    };
    return k;
}

/* A whole local file, or NULL: unreadable, or not under `max` bytes (errno
 * EFBIG), the most the frame that carries it may hold. */
static uint8_t *read_file(const char *path, size_t *len, uint32_t max) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    uint8_t *buf = NULL;
    long size = fseek(f, 0, SEEK_END) == 0 ? ftell(f) : -1;
    rewind(f);
    if (size >= 0 && (unsigned long)size >= max) {
        errno = EFBIG;
    } else if (size >= 0 && (buf = malloc((size_t)size + 1)) &&
               fread(buf, 1, (size_t)size, f) == (size_t)size) {
        *len = (size_t)size;
    } else {
        free(buf);
        buf = NULL;
    }
    (void)fclose(f);
    return buf;
}

/* WarmupFetch.load_encrypted: read the encrypted file here and let the
 * planner decrypt and load it. `load_ctx` is the PlannerLink. */
static int load_through_planner(void *load_ctx, const char *path, const uint8_t *key,
                                size_t key_len) {
    size_t len = 0;
    PlannerLink *l = load_ctx;
    uint8_t *blob = key_len == PLANNER_KEY_LEN ? read_file(path, &len, PLANNER_FRAME_MAX) : NULL;
    int sent = blob && len > 0 ? planner_link_send_warmup(l, key, blob, (uint32_t)len) : -1;
    /* Freed before the verdict: the planner holds its own copy for the decrypt. */
    free(blob);
    return sent == 0 ? planner_link_await_warmup(l) : -1;
}

static WarmupLoad skytale_host_loader(SkytaleHost *h) {
    WarmupLoad wl;
    warmup_load_init(&wl, &h->warmup, &h->timing);
    return wl;
}

WarmupLoadStatus skytale_host_load_index(SkytaleHost *h) {
    egress_global_init();
    WarmupLoad loader = skytale_host_loader(h);
    const WarmupLoadStatus st = warmup_load_from_server(&loader);
    if (h->warmup.key_refused) h->key_refused_at_ms = skytale_host_now_ms(h);
    return st;
}


/* The four callables the request loop runs (client_request.h), over this host. */
static ClientFacts host_facts(void *ctx) {
    const SkytaleHost *h = ctx;
    ClientFacts facts = {.offline = h->offline, .planner_alive = h->link.alive,
                         .index_loaded = h->warmup.loaded,
                         .key_refused = h->warmup.key_refused &&
                                        client_key_refusal_stands(h->key_refused_at_ms,
                                                                  skytale_host_now_ms(NULL))};
    return facts;
}

static void host_start_planner(void *ctx) {
    SkytaleHost *h = ctx;
    h->warmup.loaded = 0;
    (void)planner_link_revive(&h->link);
}

ClientLoadOutcome skytale_host_load_outcome(WarmupLoadStatus st, long server_failed) {
    switch (st) {
    case WARMUP_LOAD_OK:
    case WARMUP_LOAD_KEY_REFUSED: return CLIENT_LOAD_NONE;
    case WARMUP_LOAD_USAGE_REFUSED: return CLIENT_LOAD_ALLOWANCE_SPENT;
    case WARMUP_LOAD_RATE_LIMITED: return CLIENT_LOAD_RATE_LIMITED;
    case WARMUP_LOAD_INCOMPATIBLE: return CLIENT_LOAD_INCOMPATIBLE;
    default: break;
    }
    return server_failed ? CLIENT_LOAD_SERVER_UNAVAILABLE : CLIENT_LOAD_UNUSABLE;
}

static ClientLoadOutcome host_load_index(void *ctx) {
    SkytaleHost *h = ctx;
    h->warmup.loaded = 0;
    const WarmupLoadStatus st = skytale_host_load_index(h);
    return skytale_host_load_outcome(st, h->warmup.server_failed);
}

typedef struct {
    const PlannerCallRequest *req;
    const PlannerCallReply *reply;
} HostCall;

static ClientCallOutcome host_call(void *ctx, void *call) {
    SkytaleHost *h = ctx;
    const HostCall *c = call;
    switch (planner_caller_call(&h->caller, c->req, c->reply)) {
    case PLANNER_CALL_ANSWERED: return CLIENT_CALL_ANSWERED;
    case PLANNER_CALL_SNAPSHOT_CHANGED: return CLIENT_CALL_SNAPSHOT_CHANGED;
    default: return CLIENT_CALL_PLANNER_FAULT;
    }
}

/* One line per repair, refusal or failure; a request that is simply
 * forwarded and answered leaves none. */
static void host_journal(void *ctx, ClientState state, ClientAction act) {
    const SkytaleHost *h = ctx;
    const char *remedy = client_action_is_repair(act) ? NULL : client_state_remedy(state);
    (void)fprintf(h->err, "skytale: client %s: %s%s%s\n", client_state_name(state),
                  client_action_name(act), remedy ? "; " : "", remedy ? remedy : "");
}

static ClientRequestDeps host_request(SkytaleHost *h) {
    return (ClientRequestDeps){host_facts, host_start_planner, host_load_index, host_call,
                               host_journal, h};
}

/* Why a request is refused in `st`, in the words the reader gets. */
static void refusal_text(SkytaleHost *h, ClientState st) {
    if (st == CLIENT_OFFLINE) {
        (void)snprintf(h->index_error, sizeof(h->index_error), "%s", SKYTALE_OFFLINE_INDEX_TEXT);
    } else if (st == CLIENT_PLANNER_DOWN) {
        (void)snprintf(h->index_error, sizeof(h->index_error), "%s", SKYTALE_PLANNER_DOWN_TEXT);
    } else {
        WarmupLoad loader = skytale_host_loader(h);
        warmup_load_unavailable_text(&loader, h->index_error, sizeof(h->index_error));
    }
}

int skytale_host_require_index(SkytaleHost *h) {
    const ClientRequestDeps deps = host_request(h);
    const ClientState st = client_request_prepare(&deps, 1);
    if (st == CLIENT_READY) return 0;
    refusal_text(h, st);
    return -1;
}

int skytale_host_call(SkytaleHost *h, const PlannerCallRequest *req, const PlannerCallReply *reply) {
    const ClientRequestDeps deps = host_request(h);
    HostCall call = {req, reply};
    reply->err[0] = '\0';
    const ClientState st = client_request_run(&deps, &call);
    if (st == CLIENT_ANSWERED) return 0;
    /* A forward that failed has left its own reason; a refusal has not. */
    if (!reply->err[0])
        (void)snprintf(reply->err, reply->err_cap, "%s: %s", client_state_name(st),
                       client_state_remedy(st));
    return -1;
}

static int searches_post(void *ctx, int slot, const uint8_t *body, size_t len, CurlBuf *resp) {
    SkytaleHost *h = ctx;
    search_transport_open(&h->search);
    search_transport_restamp(&h->search);
    const SearchChannel *ch = &h->search.ch;
    EgressRequest req = {0};
    req.url = ch->url;
    req.headers = ch->hdrs.ptr;
    req.body = body;
    req.body_len = len;
    req.body_kind = EGRESS_BODY_SEALED;
    req.timeout_s = ch->timeout_s;
    req.snapshot_expect = ch->snapshot_hash;
    return egress_multi_add(h->multi, slot, &req, resp);
}

static int searches_next(void *ctx, int *slot, long wait_ms) {
    return egress_multi_next(((SkytaleHost *)ctx)->multi, slot, wait_ms);
}

static int searches_inflight(void *ctx) {
    return egress_multi_inflight(((SkytaleHost *)ctx)->multi);
}

static void searches_abandon(void *ctx) {
    egress_multi_abandon(((SkytaleHost *)ctx)->multi);
}

static uint8_t *searches_seal(void *ctx, const int64_t *sel, size_t len, size_t *out_len) {
    (void)ctx;
    return skytale_encrypt(sel, len, out_len);
}

/* The service keeps a search's ciphertext until its transfer ends; its
 * registration ends here, where the ciphertext is freed. */
static void searches_free_sealed(void *ctx, uint8_t *ct) {
    (void)ctx;
    seal_release(ct);
    skytale_free_bytes(ct);
}

static int searches_open(void *ctx, const uint8_t *ct, size_t len, int64_t *vec) {
    (void)ctx;
    return skytale_decrypt(ct, len, vec, VEC_LEN);
}

static int searches_ensure_keys(void *ctx, char *err, size_t cap) {
    return keys_lifecycle_ensure(skytale_host_keys(ctx), err, cap);
}

static int searches_resend_keys(void *ctx, char *err, size_t cap) {
    SkytaleHost *h = ctx;
    /* Cleared first, so the planner gets this upload's own reason. */
    h->last_error[0] = '\0';
    int rc = keys_lifecycle_send(skytale_host_keys(h));
    if (rc != 0) (void)snprintf(err, cap, "%s", h->last_error);
    return rc;
}

static SearchServiceDeps searches_deps(SkytaleHost *h) {
    return (SearchServiceDeps){
        .post = searches_post, .next = searches_next, .inflight = searches_inflight,
        .abandon = searches_abandon, .seal = searches_seal, .free_sealed = searches_free_sealed,
        .open = searches_open, .ensure_keys = searches_ensure_keys,
        .resend_keys = searches_resend_keys, .ctx = h};
}

/* The policy is pinned once, by the first host: the news host beside it adds
 * only where its own key upload's hash is kept. */
static void pin_egress(SkytaleHost *h) {
    char kh_path[700];
    (void)snprintf(kh_path, sizeof(kh_path), "%s/egress_keys_hash", h->identity.data_dir);
    if (h->beside) {
        egress_set_second_keys_hash_store(kh_path);
        return;
    }
    /* The API key is the one credential this client sends. */
    egress_set_policy(h->identity.server_url, h->identity.uuid, SKYTALE_VERSION,
                      h->identity.api_key, h->offline);
    egress_pin_index(h->identity.index ? h->identity.index : client_product_index(PRODUCT));
    egress_pin_second_index(h->second_index ? h->second_index : "");
    egress_pin_routes(h->routes);
    egress_set_keys_hash_store(kh_path);
}

/* The egress policy pins the one server this client may send to. The search
 * transport and warmup read only the identity and snapshot handed in here. */
int skytale_host_init(SkytaleHost *h, const EgressPolicyEnv *policy) {
    h->snapshot = (SnapshotState)SNAPSHOT_STATE_INIT;
    h->search = (SearchTransport)SEARCH_TRANSPORT_INIT;
    h->policy = *policy;
    pin_egress(h);
    h->search.identity = &h->identity;
    h->search.snapshot = &h->snapshot;
    h->search.version = SKYTALE_VERSION;
    h->search.product = PRODUCT;
    h->search.last_error = h->last_error;
    h->search.last_error_cap = sizeof(h->last_error);
    h->search.perform = egress_conn_perform;
    if (!h->perform) h->perform = egress_perform;
    if (!h->entropy) h->entropy = install_uuid_urandom;
    search_channel_set_timeout(&h->search.ch, policy->search_timeout_s);
    backoff_delay_init(&h->backoff, policy->jitter_seed);
    timing_clock_init(&h->timing, policy->timing_enabled);
    h->timing.log = h->err;
    h->warmup = (WarmupFetch){
        .server_url = h->identity.server_url, .api_key = h->identity.api_key,
        .index = h->identity.index, .data_dir = h->identity.data_dir, .client_release = SKYTALE_VERSION, .product = PRODUCT,
        .compat_too_new = client_install_command(PRODUCT),
        .err = h->err, .snapshot = &h->snapshot, .last_error = h->last_error,
        .last_error_len = sizeof(h->last_error),
        .snapshot_retry = {SNAPSHOT_HANDSHAKE_ATTEMPTS, &h->backoff, backoff_delay_usleep, NULL},
        .get_authed = get_authed, .get_ctx = h,
        .perform = h->perform, .load_encrypted = load_through_planner,
        .load_ctx = &h->link};
    h->usage = (UsageToolDeps){.fetch = usage_fetch, .ctx = h, .out = h->out, .err = h->err,
                               .last_error = h->last_error};
    h->feedback = (FeedbackToolDeps){.post = feedback_post, .ctx = h,
                                     .client_version = SKYTALE_VERSION, .last_error = h->last_error};
    (void)snprintf(h->host_tools, sizeof(h->host_tools), "%s%s%s", usage_tool_list_entries(),
                   feedback_tool_list_entries(),
                   h->second_index ? news_host_tool_list_entry() : "");
    h->multi = egress_multi_open(SEARCH_SERVICE_SLOTS);
    SearchServiceDeps deps = searches_deps(h);
    h->searches = search_service_new(&deps);
    if (!h->multi) return -1;
    planner_caller_init(&h->caller, &h->link, h->searches);
    return 0;
}

int skytale_host_start_planner(SkytaleHost *h, const char *path) {
    PlannerInit init = {
        .proto = PLANNER_PROTO_VERSION,
        .trace_states = (uint8_t)h->policy.trace_states,
        .update_pending = (uint8_t)auto_update_pending(&h->auto_update)};
    if (h->entropy(init.mint_key, PLANNER_KEY_LEN) != 0) return -1;
    (void)snprintf(h->planner_path, sizeof(h->planner_path), "%s", path);
    return planner_link_start(&h->link, path, &init, h->entropy);
}

/* The first host's identity under the news index's name and data directory,
 * with no key upload recorded yet: that record is one index's. */
static void news_identity(const SkytaleHost *h, ClientIdentity *id) {
    *id = h->identity;
    id->keys_hash[0] = '\0';
    id->key_upload = (KeysUpload){0};
    (void)client_identity_use_index(id, h->second_index);
}

SkytaleHost *skytale_host_news(SkytaleHost *h) {
    if (h->news || !h->second_index) return h->news;
    SkytaleHost *news = xcalloc(1, sizeof(*news));
    news->beside = h;
    news->out = h->out;
    news->err = h->err;
    news->perform = h->perform;
    news->entropy = h->entropy;
    news->offline = h->offline;
    news->routes = h->routes;
    news->snapshot_pubkey = h->snapshot_pubkey;
    news_identity(h, &news->identity);
    h->news = news;
    /* Either failure takes the one way down, which also stops a planner that did start. */
    int failed = skytale_host_init(news, &h->policy) != 0;
    failed += skytale_host_start_planner(news, h->planner_path) != 0;
    if (failed) skytale_host_news_stop(h);
    return h->news;
}

void skytale_host_news_stop(SkytaleHost *h) {
    if (!h->news) return;
    planner_link_stop(&h->news->link);
    free(h->news);
    h->news = NULL;
}

void skytale_host_planner_path(const char *exe_dir, char *out, size_t out_len) {
    char lib[1100];
    (void)snprintf(out, out_len, "%s/%s", exe_dir, SKYTALE_PLANNER_NAME);
    if (access(out, X_OK) == 0) return;
    (void)snprintf(lib, sizeof(lib), "%s/lib/%s", exe_dir, SKYTALE_PLANNER_NAME);
    if (access(lib, X_OK) == 0) (void)snprintf(out, out_len, "%s", lib);
}
