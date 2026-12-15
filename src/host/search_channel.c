#include "search_channel.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

void hdr_reset(HdrSet *h) {
    h->n = 0;
    h->ptr[0] = NULL;
}

void hdr_addf(HdrSet *h, const char *fmt, ...) {
    if (h->n >= HDR_MAX) return;
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(h->buf[h->n], EGRESS_MAX_HEADER_LEN, fmt, ap);
    va_end(ap);
    h->ptr[h->n] = h->buf[h->n];
    h->n++;
    h->ptr[h->n] = NULL;
}

void search_auth_headers(HdrSet *h, const char *api_key) {
    search_auth_headers_for(h, api_key, NULL);
}

void search_auth_headers_for(HdrSet *h, const char *api_key, const char *index) {
    if (api_key[0])
        hdr_addf(h, "Authorization: Bearer %s", api_key);
    if (!index) index = egress_policy_index();
    if (index[0])
        hdr_addf(h, "X-Skytale-Index: %s", index);
}


void search_headers(HdrSet *h, const SearchIdentity *id) {
    hdr_reset(h);
    hdr_addf(h, "Content-Type: application/octet-stream");
    search_auth_headers_for(h, id->api_key, id->index);
    if (id->keys_hash[0])
        hdr_addf(h, "X-Keys-Hash: %s", id->keys_hash);
    hdr_addf(h, "X-Client-Version: %s", id->version);
}

#define DECIMAL_BASE 10

long search_timeout_parse(const char *env_value) {
    long v = env_value && env_value[0] ? strtol(env_value, NULL, DECIMAL_BASE) : 0;
    return v > 0 ? v : SEARCH_TIMEOUT_DEFAULT_S;
}

void search_channel_set_timeout(SearchChannel *c, long timeout_s) {
    c->timeout_s = timeout_s;
}

void search_channel_open(SearchChannel *c, const char *server_url, const char *uuid) {
    if (c->conn) return;
    (void)snprintf(c->url, sizeof(c->url), "%s/hop?uuid=%s", server_url, uuid);
    c->conn = egress_conn_new();
}

void search_channel_set_identity(SearchChannel *c, const SearchIdentity *id) {
    search_headers(&c->hdrs, id);
    (void)snprintf(c->snapshot_hash, sizeof(c->snapshot_hash), "%s", id->snapshot_hash);
}
