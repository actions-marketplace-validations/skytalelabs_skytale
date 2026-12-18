/* The endpoint allowlist: which URLs the client can request. A URL must
 * begin with an allowed base, its remainder must be one of a fixed set of
 * exact paths, and any query must be the one shape that path pins, so no
 * URL can carry query text.
 */
#ifndef SKYTALE_EGRESS_URL_POLICY_H
#define SKYTALE_EGRESS_URL_POLICY_H

#include <stdio.h>
#include <string.h>

#include "client_product.h"
#include "egress_ledger_rule.h"
#include "egress_routes.h"
#include "http_egress.h"

/* The API and release-site origins, fixed here so no caller can change them. */
static const char *const EGRESS_FIXED_BASES[] = {
    SKYTALE_API_ORIGIN,
    SKYTALE_SITE_ORIGIN,
    NULL,
};

/* A host and optional port, nothing else. */
#define EGRESS_HOST_CHARS "abcdefghijklmnopqrstuvwxyz" \
                          "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:"
/* file:// names a path on this machine instead of a host. */
#define EGRESS_FILE_CHARS EGRESS_HOST_CHARS "/_~"

/* 1 when the host before any ":port" is exactly "localhost" or in 127.0.0.0/8. */
static inline int egress_host_loopback(const char *host) {
    size_t n = strcspn(host, ":");
    if (n == strlen("localhost") && strncmp(host, "localhost", n) == 0) return 1;
    return n > 4 && strncmp(host, "127.", 4) == 0 &&
           strspn(host, "0123456789.") >= n;
}

static inline int egress_base_chars(const char *s, const char *allowed) {
    if (!*s) return 0;
    for (; *s; s++)
        if (!strchr(allowed, (unsigned char)*s)) return 0;
    return 1;
}

/* The one base a caller may name, held to a bare origin so it cannot carry
 * a path or query of its own. http:// is allowed only to loopback, since
 * requests carry the API key. file:// reaches no network. */
static inline int egress_base_shape_ok(const char *base) {
    if (!base || strlen(base) >= EGRESS_BASE_MAX) return 0;
    if (strncmp(base, "https://", 8) == 0)
        return egress_base_chars(base + 8, EGRESS_HOST_CHARS);
    if (strncmp(base, "http://", 7) == 0)
        return egress_base_chars(base + 7, EGRESS_HOST_CHARS) &&
               egress_host_loopback(base + 7);
    if (strncmp(base, "file://", 7) == 0)
        return egress_base_chars(base + 7, EGRESS_FILE_CHARS);
    return 0;
}

/* The two paths a SIGNUP body may go to, and its size limit. */
#define EGRESS_SIGNUP_REQUEST_PATH "/request-link"
#define EGRESS_SIGNUP_VERIFY_PATH "/verify"
#define EGRESS_SIGNUP_BODY_MAX 512

/* Which query a path may carry: the pinned install uuid, or none. */
typedef enum {
    EGRESS_Q_UUID,
    EGRESS_Q_NONE
} EgressPathQuery;

/* `max_response` bounds a reply's size in memory; every path has one. */
typedef struct {
    const char *path;
    EgressPathQuery query;
    size_t max_response;
    EgressRoute route;
} EgressPathRule;

/* The exact paths the client requests; exact so no text can ride in a path.
 * The release and ledger paths are matched by shape below. */
static const EgressPathRule EGRESS_ALLOWED_PATHS[] = {
    {"/hop", EGRESS_Q_UUID, EGRESS_RESPONSE_CAP_SEARCH, EGRESS_ROUTE_SEARCH},
    {"/cache", EGRESS_Q_UUID, EGRESS_RESPONSE_CAP_SMALL, EGRESS_ROUTE_KEYS},
    {"/snapshot", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL, EGRESS_ROUTE_SNAPSHOT},
    {"/warmup", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_WARMUP, EGRESS_ROUTE_WARMUP},
    {"/up", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL, EGRESS_ROUTE_UP},
    {EGRESS_SIGNUP_REQUEST_PATH, EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL, EGRESS_ROUTE_SIGNUP},
    {EGRESS_SIGNUP_VERIFY_PATH, EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL, EGRESS_ROUTE_SIGNUP},
    {"/v1/usage", EGRESS_Q_NONE, EGRESS_RESPONSE_CAP_SMALL, EGRESS_ROUTE_USAGE},
    {NULL, EGRESS_Q_UUID, EGRESS_RESPONSE_CAP_SMALL, EGRESS_ROUTE_SEARCH},
};

static const EgressPathRule EGRESS_RELEASES_RULE = {"/releases", EGRESS_Q_NONE,
                                                    EGRESS_RESPONSE_CAP_VERSION,
                                                    EGRESS_ROUTE_RELEASE};

/* /releases/<name>-<os>-<arch>.version for this executable's own name only.
 * "<os>-<arch>" is held to a short charset (with "_" for x86_64). */
static inline int egress_releases_under(const char *path, size_t len, const char *pre) {
    static const char *suf = ".version";
    size_t pl = strlen(pre), sl = strlen(suf);
    if (len <= pl + sl || len - pl - sl > 24 ||
        strncmp(path, pre, pl) != 0 ||
        strncmp(path + len - sl, suf, sl) != 0)
        return 0;
    for (size_t i = pl; i < len - sl; i++)
        if (!strchr("abcdefghijklmnopqrstuvwxyz0123456789-_",
                    (unsigned char)path[i]))
            return 0;
    return 1;
}

static inline int egress_releases_path(const char *path, size_t len) {
    char pre[64];
    (void)snprintf(pre, sizeof(pre), "/releases/%s-", client_product_name(SKYTALE_PRODUCT));
    return egress_releases_under(path, len, pre);
}

/* The published snapshot ledger; its path shape is egress_ledger_rule.h. */
static const EgressPathRule EGRESS_LEDGER_RULE = {EGRESS_LEDGER_PATH_PREFIX, EGRESS_Q_NONE,
                                                  EGRESS_RESPONSE_CAP_SMALL,
                                                  EGRESS_ROUTE_LEDGER};

/* The rule for `path`, or NULL when the client never requests it. */
static inline const EgressPathRule *egress_path_rule(const char *path,
                                                     size_t len) {
    for (int i = 0; EGRESS_ALLOWED_PATHS[i].path; i++)
        if (strlen(EGRESS_ALLOWED_PATHS[i].path) == len &&
            strncmp(path, EGRESS_ALLOWED_PATHS[i].path, len) == 0)
            return &EGRESS_ALLOWED_PATHS[i];
    if (egress_releases_path(path, len)) return &EGRESS_RELEASES_RULE;
    return egress_ledger_path(path, len) ? &EGRESS_LEDGER_RULE : NULL;
}

/* `lead` + "uuid=" + the pinned uuid, and nothing after it. */
static inline int egress_pinned_uuid(const EgressPolicy *p, const char *q,
                                     char lead) {
    char expect[160];
    (void)snprintf(expect, sizeof(expect), "%cuuid=%s", lead, p->uuid);
    return strcmp(q, expect) == 0;
}

/* Only the shape its path pins. The pinned uuid is validated as RFC 4122
 * where it is loaded. */
static inline int egress_query_ok(const EgressPolicy *p,
                                  const EgressPathRule *rule, const char *q) {
    if (rule->query == EGRESS_Q_NONE) return 0;
    return egress_pinned_uuid(p, q, '?');
}

static inline const char *egress_base_rest(const char *base, const char *url) {
    size_t bl = strlen(base);
    return bl && strncmp(url, base, bl) == 0 ? url + bl : NULL;
}

/* The remainder after an allowed base, or NULL. */
static inline const char *egress_url_after_base(const EgressPolicy *p,
                                                const char *url) {
    for (int i = 0; EGRESS_FIXED_BASES[i]; i++) {
        const char *rest = egress_base_rest(EGRESS_FIXED_BASES[i], url);
        if (rest) return rest;
    }
    return egress_base_rest(p->server, url);
}

/* The path between the base and any query; empty on no match. */
static inline void egress_url_path(const EgressPolicy *p, const char *url,
                                   char *out, size_t out_sz) {
    out[0] = '\0';
    const char *rest = egress_url_after_base(p, url);
    if (!rest) return;
    const char *q = strchr(rest, '?');
    size_t n = q ? (size_t)(q - rest) : strlen(rest);
    if (n >= out_sz) n = out_sz - 1;
    memcpy(out, rest, n);
    out[n] = '\0';
}

/* The rule `url` falls under, or NULL when it is not allowed. */
static inline const EgressPathRule *egress_url_rule(const EgressPolicy *p, const char *url) {
    const char *rest = egress_url_after_base(p, url);
    if (!rest || rest[0] != '/') return NULL;
    const char *q = strchr(rest, '?');
    size_t path_len = q ? (size_t)(q - rest) : strlen(rest);
    const EgressPathRule *rule = egress_path_rule(rest, path_len);
    if (rule && q && !egress_query_ok(p, rule, q)) return NULL;
    return rule;
}

static inline int egress_url_tail(const char *url, size_t len,
                                  const char *tail) {
    size_t tl = strlen(tail);
    return len >= tl && memcmp(url + len - tl, tail, tl) == 0;
}

/* The reply size cap for an already-admitted `url`, matched on its tail.
 * No match gets the small cap. */
static inline size_t egress_endpoint_cap(const char *url) {
    const char *q = strchr(url, '?');
    size_t len = q ? (size_t)(q - url) : strlen(url);
    for (int i = 0; EGRESS_ALLOWED_PATHS[i].path; i++)
        if (egress_url_tail(url, len, EGRESS_ALLOWED_PATHS[i].path))
            return EGRESS_ALLOWED_PATHS[i].max_response;
    if (egress_url_tail(url, len, ".version"))
        return EGRESS_RELEASES_RULE.max_response;
    return EGRESS_RESPONSE_CAP_SMALL;
}

#endif /* SKYTALE_EGRESS_URL_POLICY_H */
