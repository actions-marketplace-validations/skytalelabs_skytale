/* The network egress. Every libcurl transfer call in the binary is in this file. */
#include "http_egress.h"
#include "ciphertext_seal.h"
#include "egress_header_policy.h"
#include "egress_pins.h"
#include "egress_url_policy.h"
#include "slow_transfer.h"
#include "xalloc.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <openssl/ssl.h>

/* The one process-wide pins instance behind the C ABI below. */
static EgressPins *egress_pins(void) {
    static EgressPins pins = EGRESS_PINS_INIT;
    return &pins;
}

int egress_pins_keys_hash(const char *hex) {
    return egress_capture_pins_keys_hash(&egress_pins()->capture, hex);
}

int egress_adopt_keys_hash(const char *hex) {
    return egress_capture_adopt_keys_hash(&egress_pins()->capture, hex);
}

void egress_set_keys_hash_store(const char *path) {
    egress_capture_open_keys_hash(&egress_pins()->capture, path);
}

int egress_second_pins_keys_hash(const char *hex) {
    return egress_capture_pins_keys_hash(&egress_pins()->second, hex);
}

int egress_second_adopt_keys_hash(const char *hex) {
    return egress_capture_adopt_keys_hash(&egress_pins()->second, hex);
}

void egress_set_second_keys_hash_store(const char *path) {
    egress_capture_open_keys_hash(&egress_pins()->second, path);
}

void egress_set_policy(const char *server, const char *uuid,
                       const char *version, const char *api_key, int offline) {
    const EgressPolicySpec spec = {server, uuid, version, api_key};
    EgressPolicy *p = &egress_pins()->policy;
    int pins_now = !p->pinned;
    egress_policy_init(p, &spec);
    if (pins_now) p->offline = offline;
}
const char *egress_policy_index(void) { return egress_pins()->policy.index; }

void egress_pin_routes(unsigned routes) {
    egress_policy_pin_routes(&egress_pins()->policy, routes);
}

void egress_pin_index(const char *index) {
    egress_policy_pin_index(&egress_pins()->policy, index);
}

void egress_pin_second_index(const char *index) {
    egress_policy_pin_second_index(&egress_pins()->policy, index);
}

/* The sign-up body goes only to the two sign-up paths, size-bounded. */
static int signup_ok(const EgressPins *pins, const EgressRequest *req) {
    /* One byte longer than the route, so a longer path cannot truncate to it. */
    char path[sizeof(EGRESS_SIGNUP_REQUEST_PATH) + 1];
    egress_url_path(&pins->policy, req->url, path, sizeof(path));
    int ours = strcmp(path, EGRESS_SIGNUP_REQUEST_PATH) == 0 ||
               strcmp(path, EGRESS_SIGNUP_VERIFY_PATH) == 0;
    return ours && req->body_len <= EGRESS_SIGNUP_BODY_MAX;
}

/* A body is admitted on its registration, never on what it looks like. */
static EgressAdmit admit_body(const EgressPins *pins, const EgressRequest *req) {
    if (!req->body) return EGRESS_ADMIT_OK;
    if (req->body_kind == EGRESS_BODY_NONE)
        return EGRESS_ADMIT_UNDECLARED_BODY;
    if (req->body_kind == EGRESS_BODY_SIGNUP)
        return signup_ok(pins, req) ? EGRESS_ADMIT_OK : EGRESS_ADMIT_STRAY_SIGNUP;
    if (req->body_kind == EGRESS_BODY_SEALED) {
        /* A query body must be the encryptor's unmodified output, at the
         * fixed ciphertext length. */
        if (!seal_matches(req->body, req->body_len))
            return EGRESS_ADMIT_UNSEALED_BODY;
        if (seal_expected_len() && req->body_len != seal_expected_len())
            return EGRESS_ADMIT_WRONG_LENGTH;
    }
    /* A PUBLIC body must be the registered computation-key upload. */
    if (req->body_kind == EGRESS_BODY_PUBLIC &&
        !seal_matches_public(req->body, req->body_len))
        return EGRESS_ADMIT_UNSEALED_PUBLIC;
    return EGRESS_ADMIT_OK;
}

EgressAdmit egress_admit_pins(const EgressPins *pins, const EgressRequest *req) {
    const EgressPathRule *rule = egress_url_rule(&pins->policy, req->url);
    if (!rule) return EGRESS_ADMIT_BAD_URL;
    if (!(rule->route & pins->policy.routes)) return EGRESS_ADMIT_ROUTE_WITHHELD;
    EgressAdmit body = admit_body(pins, req);
    if (body != EGRESS_ADMIT_OK) return body;
    return egress_admit_headers(pins, req);
}

EgressAdmit egress_admit(const EgressRequest *req) {
    return egress_admit_pins(egress_pins(), req);
}

const char *egress_admit_reason(EgressAdmit a) {
    switch (a) {
    case EGRESS_ADMIT_OK:              return "ok";
    case EGRESS_ADMIT_UNDECLARED_BODY: return "body with no declared kind";
    case EGRESS_ADMIT_UNSEALED_BODY:   return "body is not the local encryptor's output";
    case EGRESS_ADMIT_UNSEALED_PUBLIC: return "PUBLIC body is not the sealed key upload";
    case EGRESS_ADMIT_WRONG_LENGTH:    return "sealed body is not the ciphertext length";
    case EGRESS_ADMIT_STRAY_SIGNUP:    return "sign-up body off its routes or over its cap";
    case EGRESS_ADMIT_BAD_URL:         return "URL is not an allowed endpoint";
    case EGRESS_ADMIT_ROUTE_WITHHELD:  return "endpoint is not one this run's mode may use";
    case EGRESS_ADMIT_BAD_HEADER:      return "header name not on the allowlist";
    case EGRESS_ADMIT_BAD_HEADER_VALUE:return "header value fails its shape rule";
    case EGRESS_ADMIT_OVERLONG_HEADER: return "header longer than the cap";
    case EGRESS_ADMIT_STALE_SNAPSHOT_ID:
        return "X-Snapshot-Id is not the snapshot egress pinned";
    }
    return "unknown";
}

/* A refusal halts the process before any byte leaves. A stale snapshot id
 * (both values come from the server) and offline mode refuse without a
 * halt. Returns 0 to send, non-zero to refuse. */
static int egress_enforce(const EgressRequest *req) {
    if (egress_pins()->policy.offline) return -1;
    EgressAdmit a = egress_admit(req);
    if (a == EGRESS_ADMIT_OK) return 0;
    if (a == EGRESS_ADMIT_STALE_SNAPSHOT_ID) {
        fprintf(stderr, "skytale: egress refused (%s); not sending\n",
                egress_admit_reason(a));
        return -1;
    }
    fprintf(stderr, "skytale: egress refused (%s); aborting rather than send\n",
            egress_admit_reason(a));
    abort();
}

void curlbuf_init(CurlBuf *b) {
    b->data = (uint8_t *)xmalloc(4096);
    b->len = 0;
    b->cap = 4096;
    b->http_code = 0;
    b->oom = 0;
    b->max_len = 0;
    b->too_large = 0;
    b->retry_after_s = 0;
}

void curlbuf_free(CurlBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

/* A short write aborts the transfer cleanly on overflow or OOM. */
size_t egress_write_cb(void *ptr, size_t size, size_t nmemb, void *userp) {
    CurlBuf *b = (CurlBuf *)userp;
    size_t total = size * nmemb;
    /* Enforced here too: CURLOPT_MAXFILESIZE_LARGE misses chunked replies. */
    if (b->max_len && b->len + total > b->max_len) {
        b->too_large = 1;
        return 0;
    }
    if (b->len + total > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 4096;
        while (nc < b->len + total) nc *= 2;
        uint8_t *nd = (uint8_t *)realloc(b->data, nc);
        if (!nd) { b->oom = 1; return 0; }
        b->data = nd;
        b->cap = nc;
    }
    memcpy(b->data + b->len, ptr, total);
    b->len += total;
    return total;
}

/* The one process-wide connection and TLS-session cache, attached to every
 * handle so the snapshot GET, a key upload and the first search share one
 * TCP and TLS session instead of handshaking three times. */
static CURLSH **egress_share(void) {
    static CURLSH *share = NULL;
    return &share;
}

/* curl_share_init returns NULL only out of memory, and every share entry
 * point rejects a NULL handle, so the no-share fallback needs no branch. */
void egress_global_init(void) {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    CURLSH **share = egress_share();
    *share = curl_share_init();
    /* Egress is single-threaded (the client's one thread reads planner
     * frames), so the share needs no lock callbacks. */
    curl_share_setopt(*share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
    curl_share_setopt(*share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
}

void egress_global_cleanup(void) {
    CURLSH **share = egress_share();
    curl_share_cleanup(*share);
    *share = NULL;
    curl_global_cleanup();
}
const char *egress_strerror(CURLcode rc) { return curl_easy_strerror(rc); }

/* OpenSSL 3.2 is the first release that can name the group a handshake
 * agreed, and the OpenSSL this client statically links is newer than that. */
const char *egress_tls_group_name(void *ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    return SSL_get0_group_name((SSL *)ssl);
#else
    (void)ssl;
    return NULL;
#endif
}

/* Every post-quantum group carries ML-KEM in its name, pure (MLKEM1024) or
 * hybrid (X25519MLKEM768, SecP384r1MLKEM1024), and names are caseless. */
#define EGRESS_TLS_HYBRID_MARK "MLKEM"

static int group_is_hybrid(const char *group) {
    const size_t mark = strlen(EGRESS_TLS_HYBRID_MARK);
    for (const char *p = group; *p; p++)
        if (strncasecmp(p, EGRESS_TLS_HYBRID_MARK, mark) == 0) return 1;
    return 0;
}

EgressTlsVerdict egress_tls_verdict(const char *version, const char *group) {
    if (strcmp(version, EGRESS_TLS_VERSION) != 0) return EGRESS_TLS_DOWNGRADED;
    if (!group || !group[0]) return EGRESS_TLS_UNNAMED;
    return group_is_hybrid(group) ? EGRESS_TLS_HYBRID : EGRESS_TLS_CLASSICAL;
}

const char *egress_tls_reason(EgressTlsVerdict v) {
    switch (v) {
    case EGRESS_TLS_HYBRID:     return "a post-quantum hybrid group";
    case EGRESS_TLS_CLASSICAL:  return "a classical group, with no post-quantum part";
    case EGRESS_TLS_DOWNGRADED: return "a TLS older than 1.3, which has no hybrid group";
    case EGRESS_TLS_UNNAMED:    return "a group this TLS library cannot name";
    }
    return "unknown";
}

int egress_tls_refuses(EgressTlsVerdict v) {
    return v != EGRESS_TLS_HYBRID;
}

/* The SSL object of the connection this transfer used, or NULL when it ran
 * no TLS at all (a file:// read, a plain http: server in a test). */
static void *egress_tls_session(CURL *c) {
    struct curl_tlssessioninfo *info = NULL;
    if (curl_easy_getinfo(c, CURLINFO_TLS_SSL_PTR, &info) != CURLE_OK || !info)
        return NULL;
    return info->backend == CURLSSLBACKEND_OPENSSL ? info->internals : NULL;
}

/* Returns 0 to fail the transfer: a handshake that was not post-quantum
 * hybrid is refused, and named once per process. */
static int egress_tls_admit(EgressPins *pins, CURL *c) {
    void *ssl = egress_tls_session(c);
    if (!ssl) return 1;
    const char *version = SSL_get_version((SSL *)ssl);
    EgressTlsVerdict v = egress_tls_verdict(version, egress_tls_group_name(ssl));
    if (v == EGRESS_TLS_HYBRID) return 1;
    if (!pins->tls.warned) {
        pins->tls.warned = 1;
        fprintf(stderr, "skytale: refused a %s connection with %s\n", version,
                egress_tls_reason(v));
    }
    return !egress_tls_refuses(v);
}

/* TLS verification is explicit, since libcurl's defaults vary by build.
 * LOW_SPEED_* aborts only a stalled transfer, so a slow link still finishes. */
void egress_set_common_opts(CURL *c) {
    /* Here rather than at handle creation: egress_conn_perform resets its
     * handle before every transfer, which drops the share. */
    curl_easy_setopt(c, CURLOPT_SHARE, *egress_share());
    curl_easy_setopt(c, CURLOPT_USERAGENT, EGRESS_USER_AGENT);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 5L);
    curl_easy_setopt(c, CURLOPT_TCP_NODELAY, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
    /* The only schemes a transfer may use; file:// reaches no network. */
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https,file");
    /* TLS 1.3 floor: no earlier version has a post-quantum group. The groups
     * and the single suite are the CNSA 2.0 TLS profile's. */
    curl_easy_setopt(c, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_3);
    curl_easy_setopt(c, CURLOPT_SSL_EC_CURVES, EGRESS_TLS_GROUPS);
    curl_easy_setopt(c, CURLOPT_TLS13_CIPHERS, EGRESS_TLS13_CIPHERS);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_LIMIT, SLOW_TRANSFER_STALL_BPS);
    curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, SLOW_TRANSFER_STALL_SECS);
}

struct curl_slist *egress_build_headers(const char *const *headers) {
    struct curl_slist *hdrs = NULL;
    if (!headers) return NULL;
    for (int i = 0; headers[i]; i++)
        hdrs = curl_slist_append(hdrs, headers[i]);
    return hdrs;
}

/* Passes the HTTP status to the sink so it can refuse a non-200 before
 * writing to disk. */
typedef struct {
    size_t (*sink)(void *ctx, const uint8_t *ptr, size_t len, long http_code);
    void *ctx;
    CURL *curl;
} SinkBridge;

static size_t egress_sink_cb(void *ptr, size_t size, size_t nmemb, void *userp) {
    SinkBridge *b = (SinkBridge *)userp;
    long code = 0;
    curl_easy_getinfo(b->curl, CURLINFO_RESPONSE_CODE, &code);
    return b->sink(b->ctx, (const uint8_t *)ptr, size * nmemb, code);
}

#define STAMP_HEADER "X-Server-Snapshot-Hash:"
#define RETRY_AFTER_HEADER "Retry-After:"

/* The value of `name` in a header line; NULL when the line names another. */
static const char *header_value(const char *line, size_t n, const char *name,
                                size_t *vlen) {
    size_t k = strlen(name);
    if (n <= k || strncasecmp(line, name, k) != 0) return NULL;
    while (k < n && line[k] == ' ') k++;
    *vlen = n - k;
    return line + k;
}

/* Hex only, at most SNAPSHOT_HASH_LEN characters. */
static void record_stamp(CurlBuf *b, const char *v, size_t vlen) {
    size_t i = 0, o = 0;
    while (i < vlen && o < SNAPSHOT_HASH_LEN && isxdigit((unsigned char)v[i]))
        b->snapshot_stamp[o++] = v[i++];
    b->snapshot_stamp[o] = '\0';
}

/* Delta-seconds only, clamped; an HTTP-date reads as none. */
static void record_retry_after(CurlBuf *b, const char *v, size_t vlen) {
    long secs = 0;
    size_t i = 0;
    while (i < vlen && i < 9 && isdigit((unsigned char)v[i]))
        secs = (secs * 10) + (v[i++] - '0');
    if (i == 0) return;
    b->retry_after_s = secs > EGRESS_RETRY_AFTER_MAX ? EGRESS_RETRY_AFTER_MAX : secs;
}

/* Longer than any percent. */
#define USAGE_NUMBER_DIGITS 11
#define USAGE_NUMBER_RADIX 10

/* The leading whole number, or -1 when absent or too long. */
static long header_number(const char *v, size_t vlen) {
    long val = 0;
    size_t i = 0;
    while (i < vlen && i <= USAGE_NUMBER_DIGITS && isdigit((unsigned char)v[i]))
        val = (val * USAGE_NUMBER_RADIX) + (v[i++] - '0');
    return i > 0 && i <= USAGE_NUMBER_DIGITS ? val : -1;
}

/* The share-used header (usage_headers.h). */
static void record_usage(CurlBuf *b, const char *line, size_t n) {
    size_t vlen = 0;
    const char *v = header_value(line, n, "X-Skytale-Used-Pct:", &vlen);
    long val = v ? header_number(v, vlen) : -1;
    if (val < 0) return;
    b->usage.used_pct = val;
    b->usage.seen = 1;
}

size_t egress_header_cb(char *line, size_t size, size_t nmemb, void *userp) {
    CurlBuf *b = (CurlBuf *)userp;
    size_t n = size * nmemb, vlen = 0;
    record_usage(b, line, n);
    const char *v = header_value(line, n, STAMP_HEADER, &vlen);
    if (v) {
        record_stamp(b, v, vlen);
        return n;
    }
    v = header_value(line, n, RETRY_AFTER_HEADER, &vlen);
    if (v) record_retry_after(b, v, vlen);
    return n;
}

long egress_stamped_status(const CurlBuf *b, long http_code) {
    if (http_code == 200 && b->snapshot_expect[0] && b->snapshot_stamp[0] &&
        strcmp(b->snapshot_expect, b->snapshot_stamp) != 0)
        return 409;
    return http_code;
}

/* Returns 0 when the handshake policy refuses the connection just used. */
static int egress_settle(CURL *c, CurlBuf *b) {
    long code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code);
    b->http_code = egress_stamped_status(b, code);
    return egress_tls_admit(egress_pins(), c);
}

static void egress_apply(CURL *c, const EgressRequest *req, CurlBuf *resp,
                         struct curl_slist *hdrs) {
    curl_easy_setopt(c, CURLOPT_URL, req->url);
    if (hdrs) curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);
    if (req->body) {
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, req->body);
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE, (long)req->body_len);
    }
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, egress_write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, resp);
    /* Only a streamed transfer is uncapped: it buffers nothing. */
    resp->max_len = req->write_sink ? 0 : egress_endpoint_cap(req->url);
    resp->too_large = 0;
    curl_easy_setopt(c, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)resp->max_len);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, egress_header_cb);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, resp);
    (void)snprintf(resp->snapshot_expect, sizeof(resp->snapshot_expect), "%s",
                   req->snapshot_expect ? req->snapshot_expect : "");
    resp->snapshot_stamp[0] = '\0';
    resp->usage = (UsageHeaders){0};
    /* Set even at 0 (uncapped), so no default deadline applies. */
    curl_easy_setopt(c, CURLOPT_TIMEOUT, req->timeout_s);
    if (req->progress_cb) {
        curl_easy_setopt(c, CURLOPT_NOPROGRESS, 0L);
        curl_easy_setopt(c, CURLOPT_XFERINFOFUNCTION, req->progress_cb);
        curl_easy_setopt(c, CURLOPT_XFERINFODATA, req->progress_data);
    }
    egress_set_common_opts(c);
    /* A reply may send nothing until its deadline, so the stall window
     * stretches to it. */
    if (req->timeout_s > SLOW_TRANSFER_STALL_SECS)
        curl_easy_setopt(c, CURLOPT_LOW_SPEED_TIME, req->timeout_s);
}

static CURL *egress_easy_new(const EgressRequest *req, CurlBuf *resp,
                             struct curl_slist **hdrs) {
    CURL *c = curl_easy_init();
    if (!c) return NULL;
    *hdrs = egress_build_headers(req->headers);
    egress_apply(c, req, resp, *hdrs);
    return c;
}

struct EgressConn { CURL *easy; };

EgressConn *egress_conn_new(void) {
    EgressConn *conn = (EgressConn *)xmalloc(sizeof(EgressConn));
    conn->easy = curl_easy_init();
    if (!conn->easy) { free(conn); return NULL; }
    return conn;
}

void egress_conn_free(EgressConn *conn) {
    if (!conn) return;
    if (conn->easy) curl_easy_cleanup(conn->easy);
    free(conn);
}

/* egress_perform on a persistent handle, so the connection is reused. */
CURLcode egress_conn_perform(EgressConn *conn, const EgressRequest *req,
                             CurlBuf *resp) {
    if (!conn || !conn->easy) return CURLE_FAILED_INIT;
    curlbuf_init(resp);
    if (egress_enforce(req) != 0) return CURLE_SEND_ERROR;

    struct curl_slist *hdrs = egress_build_headers(req->headers);
    curl_easy_reset(conn->easy);
    egress_apply(conn->easy, req, resp, hdrs);

    CURLcode res = curl_easy_perform(conn->easy);
    if (res == CURLE_OK && !egress_settle(conn->easy, resp)) res = CURLE_SSL_CIPHER;

    /* libcurl reads the list during the transfer. */
    if (hdrs) curl_slist_free_all(hdrs);
    return res;
}

CURLcode egress_perform(const EgressRequest *req, CurlBuf *resp) {
    curlbuf_init(resp);
    if (egress_enforce(req) != 0) return CURLE_SEND_ERROR;
    struct curl_slist *hdrs = NULL;
    CURL *c = egress_easy_new(req, resp, &hdrs);
    if (!c) { curlbuf_free(resp); return CURLE_FAILED_INIT; }

    /* Streamed transfers write to the caller's sink instead of resp. */
    SinkBridge bridge;
    if (req->write_sink) {
        bridge.sink = req->write_sink;
        bridge.ctx = req->write_ctx;
        bridge.curl = c;
        curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, egress_sink_cb);
        curl_easy_setopt(c, CURLOPT_WRITEDATA, &bridge);
    }

    CURLcode res = curl_easy_perform(c);
    if (res == CURLE_OK && !egress_settle(c, resp)) res = CURLE_SSL_CIPHER;

    if (hdrs) curl_slist_free_all(hdrs);
    curl_easy_cleanup(c);
    if (res == CURLE_OK) {
        EgressPins *pins = egress_pins();
        EgressCapture *cap = egress_names_second_index(&pins->policy, req) ? &pins->second
                                                                          : &pins->capture;
        egress_capture_from_response(cap, req->url, resp);
        egress_capture_from_upload(cap, req->url, req, resp);
    }
    return res;
}

/* Concurrent transfers. Egress owns every handle and the caller names
 * transfers by slot, so no other object needs a network symbol. */
struct EgressMulti {
    CURLM *multi;
    int cap;
    CURL **easy;                 /* per slot, NULL when idle */
    struct curl_slist **hdrs;    /* per slot */
    CurlBuf **resp;              /* caller-owned buffers, per slot */
};

EgressMulti *egress_multi_open(int max_slots) {
    if (max_slots <= 0) return NULL;
    EgressMulti *m = (EgressMulti *)xcalloc(1, sizeof(*m));
    m->multi = curl_multi_init();
    if (!m->multi) { free(m); return NULL; }
    m->cap = max_slots;
    m->easy = (CURL **)xcalloc((size_t)max_slots, sizeof(CURL *));
    m->hdrs = (struct curl_slist **)xcalloc((size_t)max_slots, sizeof(struct curl_slist *));
    m->resp = (CurlBuf **)xcalloc((size_t)max_slots, sizeof(CurlBuf *));
    return m;
}

static void egress_multi_drop(EgressMulti *m, int slot) {
    if (!m->easy[slot]) return;
    curl_multi_remove_handle(m->multi, m->easy[slot]);
    curl_easy_cleanup(m->easy[slot]);
    m->easy[slot] = NULL;
    if (m->hdrs[slot]) { curl_slist_free_all(m->hdrs[slot]); m->hdrs[slot] = NULL; }
    m->resp[slot] = NULL;
}

void egress_multi_close(EgressMulti *m) {
    if (!m) return;
    for (int i = 0; i < m->cap; i++) egress_multi_drop(m, i);
    curl_multi_cleanup(m->multi);
    free(m->easy);
    free(m->hdrs);
    free(m->resp);
    free(m);
}

/* Also called from add, so a transfer starts before the next is encrypted. */
static int egress_multi_pump(EgressMulti *m) {
    int running = 0;
    curl_multi_perform(m->multi, &running);
    return running;
}

/* Drops every in-flight transfer and keeps the pooled connections. */
void egress_multi_abandon(EgressMulti *m) {
    if (!m) return;
    for (int i = 0; i < m->cap; i++) egress_multi_drop(m, i);
}

int egress_multi_add(EgressMulti *m, int slot, const EgressRequest *req,
                     CurlBuf *resp) {
    if (!m || slot < 0 || slot >= m->cap || m->easy[slot]) return -1;
    if (egress_enforce(req) != 0) return -1;
    curlbuf_init(resp);
    struct curl_slist *hdrs = NULL;
    CURL *c = egress_easy_new(req, resp, &hdrs);
    if (!c) { curlbuf_free(resp); return -1; }
    m->easy[slot] = c;
    m->hdrs[slot] = hdrs;
    m->resp[slot] = resp;
    curl_multi_add_handle(m->multi, c);
    egress_multi_pump(m);
    return 0;
}

int egress_multi_inflight(EgressMulti *m) {
    if (!m) return 0;
    int n = 0;
    for (int i = 0; i < m->cap; i++) if (m->easy[i]) n++;
    return n;
}

int egress_multi_next(EgressMulti *m, int *slot, long wait_ms) {
    if (!m) return 0;
    int running = egress_multi_pump(m);

    CURLMsg *msg;
    int left;
    while ((msg = curl_multi_info_read(m->multi, &left)) != NULL) {
        if (msg->msg != CURLMSG_DONE) continue;
        for (int i = 0; i < m->cap; i++) {
            if (m->easy[i] != msg->easy_handle) continue;
            /* No CURLcode reaches the caller here, so a refused handshake
             * leaves the status a transfer failure reads as. */
            if (msg->data.result == CURLE_OK &&
                !egress_settle(m->easy[i], m->resp[i]))
                m->resp[i]->http_code = 0;
            egress_multi_drop(m, i);
            *slot = i;
            return 1;
        }
    }
    if (running > 0 && wait_ms > 0) {
        int numfds = 0;
        curl_multi_wait(m->multi, NULL, 0, (int)wait_ms, &numfds);
    }
    return 0;
}
