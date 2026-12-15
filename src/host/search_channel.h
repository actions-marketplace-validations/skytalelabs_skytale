/* The /hop channel: keep-alive connection, header set, URL and timeout.
 * Headers derive only from a SearchIdentity and the egress policy's pinned
 * values. No transfer happens here; the egress module performs them all. */
#ifndef SKYTALE_SEARCH_CHANNEL_H
#define SKYTALE_SEARCH_CHANNEL_H

#include "http_egress.h"

/* Header lines per request; each line is capped at the egress maximum. */
#define HDR_MAX 10

typedef struct {
    char buf[HDR_MAX][EGRESS_MAX_HEADER_LEN];
    const char *ptr[HDR_MAX + 1];
    int n;
} HdrSet;

/* An HdrSet is raw storage until reset; ptr is NULL-terminated. A line
 * past HDR_MAX is dropped. */
void hdr_reset(HdrSet *h);
void hdr_addf(HdrSet *h, const char *fmt, ...);

/* Everything a /hop request carries; strings are borrowed and an empty one
 * omits its header. snapshot_hash is never sent: each reply's
 * X-Server-Snapshot-Hash is checked against it. */
typedef struct {
    const char *api_key;
    const char *keys_hash;
    const char *snapshot_hash;
    const char *version;
    const char *index;   /* X-Skytale-Index; NULL sends the egress policy's pinned one */
} SearchIdentity;

/* Authorization when there is an API key, and X-Skytale-Index when the
 * egress policy pins one. Every authenticated request starts from these. */
void search_auth_headers(HdrSet *h, const char *api_key);
/* The same, naming `index`, the policy's second one; NULL names the pinned one. */
void search_auth_headers_for(HdrSet *h, const char *api_key, const char *index);


/* The one definition of the /hop header set, used by every /hop call. */
void search_headers(HdrSet *h, const SearchIdentity *id);

/* SKYTALE_SEARCH_TIMEOUT overrides the default; a non-positive or non-integer
 * value means the default. */
#define SEARCH_TIMEOUT_DEFAULT_S 25
long search_timeout_parse(const char *env_value);

#define SEARCH_URL_CAP 600

/* Handles persist across requests so libcurl reuses its connections. */
typedef struct {
    EgressConn *conn;
    char url[SEARCH_URL_CAP];
    long timeout_s;
    HdrSet hdrs;
    char snapshot_hash[SNAPSHOT_HASH_LEN + 1];  /* each request's snapshot_expect */
} SearchChannel;

#define SEARCH_CHANNEL_INIT { .timeout_s = SEARCH_TIMEOUT_DEFAULT_S }

void search_channel_set_timeout(SearchChannel *c, long timeout_s);

/* Set the URL and open the serial connection, once. `conn` stays NULL when
 * the open fails; the URL is set either way for concurrent requests. */
void search_channel_open(SearchChannel *c, const char *server_url, const char *uuid);

/* Rebuild the headers and expected snapshot from `id`. */
void search_channel_set_identity(SearchChannel *c, const SearchIdentity *id);

#endif /* SKYTALE_SEARCH_CHANNEL_H */
