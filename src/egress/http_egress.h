/*
 * Every byte the client puts on the network leaves through this module. A
 * request is a plain struct (URL, header lines, body) checked against the
 * URL, header and body rules before it is sent. The caller decides which
 * requests to make; this module decides whether each may leave.
 */
#ifndef SKYTALE_HTTP_EGRESS_H
#define SKYTALE_HTTP_EGRESS_H

#include <curl/curl.h>
#include <stddef.h>
#include <stdint.h>

#include "snapshot_body.h"
#include "usage_headers.h"

/* The most response bytes buffered per endpoint, so a reply cannot exhaust
 * memory. Each endpoint's cap is in egress_url_policy.h. Computed in size_t
 * to avoid overflow. */
#define EGRESS_RESPONSE_CAP_SMALL   ((size_t)64 * 1024)          /* every other reply */
#define EGRESS_RESPONSE_CAP_SEARCH     ((size_t)4 * 1024 * 1024)    /* a ciphertext answer */
#define EGRESS_RESPONSE_CAP_VERSION ((size_t)1024)               /* a release version string */
#define EGRESS_RESPONSE_CAP_WARMUP  ((size_t)128 * 1024 * 1024)  /* the warmup blob, buffered */

/* Response buffer, owned by the caller. */
typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    long http_code;
    int oom;  /* set on realloc failure; the transfer aborts short */
    /* 0 is uncapped (streamed). A larger body aborts with too_large set,
     * never truncated into what looks like a complete answer. */
    size_t max_len;
    int too_large;
    /* A 200 whose X-Server-Snapshot-Hash differs from snapshot_expect is
     * reported as 409. */
    char snapshot_expect[SNAPSHOT_HASH_LEN + 1];
    char snapshot_stamp[SNAPSHOT_HASH_LEN + 1];
    /* Retry-After delta-seconds, clamped; 0 when absent or an HTTP-date. */
    long retry_after_s;
    UsageHeaders usage;
} CurlBuf;

/* The longest Retry-After honoured. */
#define EGRESS_RETRY_AFTER_MAX 3600L

/* Declared by the caller and checked here. SEALED must be a registered
 * query ciphertext (ciphertext_seal.h). PUBLIC must be the registered
 * computation-key upload. FEEDBACK is the one plaintext body, the text the
 * user writes through the `feedback` tool, sent only to its own path and size-capped. */
typedef enum {
    EGRESS_BODY_NONE = 0,
    EGRESS_BODY_SEALED,
    EGRESS_BODY_PUBLIC,
    EGRESS_BODY_FEEDBACK,
} EgressBodyKind;

/* The longest header line sent; longer is refused. */
#define EGRESS_MAX_HEADER_LEN 640

/* Fixed and version-free, so it does not fingerprint the build. */
#define EGRESS_USER_AGENT "skytale"

/* One outbound request, complete. Nothing else reaches the wire. */
typedef struct {
    const char *url;
    /* NULL-terminated "Name: value" lines, or NULL. */
    const char *const *headers;
    /* NULL for a GET; on a search, the ciphertext skytale_encrypt returned. */
    const uint8_t *body;
    size_t body_len;
    EgressBodyKind body_kind;
    long timeout_s;  /* 0 leaves the transfer uncapped */
    curl_xferinfo_callback progress_cb;
    void *progress_data;
    /* Optional streaming sink, given the status so it can refuse a non-200
     * before writing. Returning < len aborts the transfer. */
    size_t (*write_sink)(void *ctx, const uint8_t *ptr, size_t len, long http_code);
    void *write_ctx;
    /* The 96-hex snapshot expected, or NULL. */
    const char *snapshot_expect;
} EgressRequest;

/* Why a request is refused before any byte is sent. */
typedef enum {
    EGRESS_ADMIT_OK = 0,
    EGRESS_ADMIT_UNDECLARED_BODY,   /* a body with no declared kind */
    EGRESS_ADMIT_UNSEALED_BODY,     /* SEALED body the encryptor never made */
    EGRESS_ADMIT_UNSEALED_PUBLIC,   /* PUBLIC body not the registered key upload */
    EGRESS_ADMIT_WRONG_LENGTH,      /* SEALED body not the ciphertext size */
    EGRESS_ADMIT_STRAY_FEEDBACK,    /* FEEDBACK body off its route or over its cap */
    EGRESS_ADMIT_BAD_URL,           /* URL off the endpoint allowlist */
    EGRESS_ADMIT_ROUTE_WITHHELD,    /* an allowed endpoint this run was not granted */
    EGRESS_ADMIT_BAD_HEADER,        /* header name not on the allowlist */
    EGRESS_ADMIT_BAD_HEADER_VALUE,  /* header value fails its shape rule */
    EGRESS_ADMIT_OVERLONG_HEADER,
    /* X-Snapshot-Id is not the pinned id. Both come from the server, so
     * this refusal fails the transfer instead of halting. */
    EGRESS_ADMIT_STALE_SNAPSHOT_ID,
} EgressAdmit;

/* The policy is fixed once at init; the capture is what egress read from a
 * reply or computed from a body it sent. A base longer than
 * EGRESS_BASE_MAX is refused, never truncated. */
#define EGRESS_BASE_MAX 256
/* Room for an index name. */
#define EGRESS_INDEX_CAP 32

typedef struct {
    /* The caller's "scheme://host[:port]", copied so its owner cannot
     * rewrite it later. "" when none was named or it was refused. */
    char server[EGRESS_BASE_MAX];
    char uuid[128];
    char version[64];
    char bearer[600];  /* "Bearer <api_key>", the only one allowed */
    char index[EGRESS_INDEX_CAP];  /* exact X-Skytale-Index, or "" -> refuse */
    /* First caller wins, so later code cannot re-pin these. */
    int pinned;
    int index_pinned;
    /* --offline: every request is refused. */
    int offline;
    /* The EgressRoute set this run may use; none until pinned. */
    unsigned routes;
    int routes_pinned;
    /* A second index one process may also name, or "": exact, like `index`. */
    char second_index[EGRESS_INDEX_CAP];
    int second_pinned;
} EgressPolicy;

#define EGRESS_POLICY_INIT { {0}, {0}, {0}, {0}, {0}, 0, 0, 0, 0, 0, {0}, 0 }

/* The echoed X-Snapshot-Id and X-Keys-Hash headers are pinned to these, so
 * no caller can substitute other bytes. */
typedef struct {
    char snap_id[64];
    char keys_hash[64];        /* SHA384(key upload)[:16] */
    char keys_hash_path[600];  /* where egress persists the above */
    /* The ceiling for a Range offset; 0 until the server publishes one. */
    long long warmup_size;
} EgressCapture;

#define EGRESS_CAPTURE_INIT { {0}, {0}, {0}, 0 }

/* `warned` keeps the refusal notice to one line per process: a query is
 * several transfers. */
typedef struct {
    int warned;
} EgressTls;

#define EGRESS_TLS_INIT { 0 }

typedef struct {
    EgressPolicy policy;
    EgressCapture capture;
    EgressTls tls;
    /* What egress read or sent under the second index: each index has its
     * own snapshot and its own key upload, so neither can stand in for the other. */
    EgressCapture second;
} EgressPins;

#define EGRESS_PINS_INIT \
    { EGRESS_POLICY_INIT, EGRESS_CAPTURE_INIT, EGRESS_TLS_INIT, EGRESS_CAPTURE_INIT }

/* The inputs a policy is fixed from. */
typedef struct {
    const char *server;
    const char *uuid;
    const char *version;
    const char *api_key;
} EgressPolicySpec;

/* Decide `req` against the given pins; egress_admit uses the process pins. */
EgressAdmit egress_admit_pins(const EgressPins *pins, const EgressRequest *req);

/* Fix the values the client may send. Called once at init; a second call
 * is ignored. */
void egress_set_policy(const char *server, const char *uuid,
                       const char *version, const char *api_key, int offline);

/* Pin X-Skytale-Index; "" sends none. A second call is ignored. */
void egress_pin_index(const char *index);

/* Pin a second index this process may also name in X-Skytale-Index. "" or
 * the first index's own name pins none. A second call is ignored. */
void egress_pin_second_index(const char *index);

/* Pin the routes this run may use. A second call is ignored. */
void egress_pin_routes(unsigned routes);
const char *egress_policy_index(void);


/* Where egress persists the keys-hash it computes. Loads any prior value. */
void egress_set_keys_hash_store(const char *path);

/* The same three for requests that name the second index. */
void egress_set_second_keys_hash_store(const char *path);
int egress_second_pins_keys_hash(const char *hex);
int egress_second_adopt_keys_hash(const char *hex);

/* 1 if X-Keys-Hash is pinned to exactly `hex`. */
int egress_pins_keys_hash(const char *hex);

/* 1 if the pin moved to `hex` because the store holds it (another local
 * process uploaded the computation keys). */
int egress_adopt_keys_hash(const char *hex);

/* The decision every send path enforces before sending: a refusal aborts
 * the process, except EGRESS_ADMIT_STALE_SNAPSHOT_ID, which fails unsent. */
EgressAdmit egress_admit(const EgressRequest *req);
const char *egress_admit_reason(EgressAdmit a);

/* What the key exchange of a finished handshake was. Read per transfer, so
 * a downgrade to TLS 1.2 or to a classical group cannot pass unseen. */
typedef enum {
    EGRESS_TLS_HYBRID = 0,    /* TLS 1.3 with an ML-KEM hybrid group */
    EGRESS_TLS_CLASSICAL,     /* TLS 1.3, no post-quantum part */
    EGRESS_TLS_DOWNGRADED,    /* older than TLS 1.3, which has no hybrid group */
    EGRESS_TLS_UNNAMED,       /* TLS 1.3 whose group the library did not name */
} EgressTlsVerdict;

/* The groups offered, in the CNSA 2.0 TLS profile's order: pure ML-KEM-1024
 * first, then the hybrid 768 group for a peer that has no 1024, then the
 * classical tail that keeps a peer without ML-KEM at all reachable. The
 * verdict above says which was agreed. */
#define EGRESS_TLS_GROUPS "MLKEM1024:X25519MLKEM768:X25519:P-256"

/* The only TLS 1.3 suite offered: CNSA 2.0 names it as the sole one, so
 * leaving the library's AES-128 default in the list fails the profile. */
#define EGRESS_TLS13_CIPHERS "TLS_AES_256_GCM_SHA384"

/* The only version a transfer may use, as SSL_get_version spells it. */
#define EGRESS_TLS_VERSION "TLSv1.3"

EgressTlsVerdict egress_tls_verdict(const char *version, const char *group);
const char *egress_tls_reason(EgressTlsVerdict v);

/* 1 when the verdict must fail the transfer: anything but a hybrid result. */
int egress_tls_refuses(EgressTlsVerdict v);

/* The group the handshake agreed, or NULL when the TLS library cannot name
 * it. `ssl` is OpenSSL's SSL *, as void * so no caller needs its header. */
const char *egress_tls_group_name(void *ssl);

/* Concurrent transfers: egress owns every handle and the caller holds
 * slot ids. Each add is admitted exactly like egress_perform. */
typedef struct EgressMulti EgressMulti;
EgressMulti *egress_multi_open(int max_slots);
void egress_multi_close(EgressMulti *m);
void egress_multi_abandon(EgressMulti *m);

/* Returns 0, or -1 for a bad or busy slot or a refused request. The body
 * is not copied and must outlive the transfer. */
int egress_multi_add(EgressMulti *m, int slot, const EgressRequest *req,
                     CurlBuf *resp);

/* 1 with *slot set when a transfer finished (its slot is then free); 0 if
 * none finished within about wait_ms. */
int egress_multi_next(EgressMulti *m, int *slot, long wait_ms);
int egress_multi_inflight(EgressMulti *m);

void curlbuf_init(CurlBuf *b);
void curlbuf_free(CurlBuf *b);

size_t egress_write_cb(void *ptr, size_t size, size_t nmemb, void *userp);
void egress_set_common_opts(CURL *c);
struct curl_slist *egress_build_headers(const char *const *headers);

/* Records X-Server-Snapshot-Hash, Retry-After and the allowance header;
 * ignores every other line. */
size_t egress_header_cb(char *line, size_t size, size_t nmemb, void *userp);

/* http_code, except a 200 stamped with an unexpected snapshot becomes 409. */
long egress_stamped_status(const CurlBuf *b, long http_code);

/* libcurl lifecycle, here so no other object needs a libcurl symbol. */
void egress_global_init(void);
void egress_global_cleanup(void);
const char *egress_strerror(CURLcode rc);

CURLcode egress_perform(const EgressRequest *req, CurlBuf *resp);

/* A kept-alive connection, so repeated requests skip the TLS handshake. */
typedef struct EgressConn EgressConn;
EgressConn *egress_conn_new(void);
void egress_conn_free(EgressConn *conn);
CURLcode egress_conn_perform(EgressConn *conn, const EgressRequest *req,
                             CurlBuf *resp);

#endif /* SKYTALE_HTTP_EGRESS_H */
