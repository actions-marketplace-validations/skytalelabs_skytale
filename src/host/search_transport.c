#include "search_transport.h"

#include <stdlib.h>

#include "server_error.h"

/* The identity a /hop request carries now. The snapshot hash is copied
 * under its lock into `snap`, which must outlive the header build. */
static void search_identity(const SearchTransport *t, SearchIdentity *id,
                         char snap[SNAPSHOT_HASH_LEN + 1]) {
    if (!snapshot_state_hash_copy(t->snapshot, snap)) snap[0] = '\0';
    id->api_key = t->identity->api_key;
    id->keys_hash = t->identity->keys_hash;
    id->snapshot_hash = snap;
    id->version = t->version;
    id->index = t->identity->index;
}

void search_transport_restamp(SearchTransport *t) {
    char snap[SNAPSHOT_HASH_LEN + 1];
    SearchIdentity id;
    search_identity(t, &id, snap);
    search_channel_set_identity(&t->ch, &id);
}

void search_transport_open(SearchTransport *t) {
    if (t->ch.conn) return;
    search_channel_open(&t->ch, t->identity->server_url, t->identity->uuid);
    search_transport_restamp(t);
}

void search_transport_set_error(const SearchTransport *t, const CurlBuf *resp,
                             const char *fallback) {
    server_error_message(resp->data, resp->len, resp->http_code, fallback,
                         t->product, (ErrorSink){t->last_error, t->last_error_cap});
}


int search_transport_post(void *ctx, const uint8_t *body, size_t body_len,
                       CurlBuf *resp) {
    SearchTransport *t = (SearchTransport *)ctx;
    search_transport_open(t);
    const SearchChannel *ch = &t->ch;
    if (!ch->conn) return -1;
    EgressRequest req = {0};
    req.url = ch->url;
    req.headers = ch->hdrs.ptr;
    req.body = body;
    req.body_len = body_len;
    req.body_kind = EGRESS_BODY_SEALED;
    req.timeout_s = ch->timeout_s;
    req.snapshot_expect = ch->snapshot_hash;
    CURLcode res = t->perform(ch->conn, &req, resp);
    if (res != CURLE_OK || resp->http_code != 200) {
        search_transport_set_error(t, resp, "server error");
        return -1;
    }
    return 0;
}

int search_transport_fetch(SearchTransport *t, const uint8_t *ct, size_t ct_len,
                        uint8_t **out, size_t *out_len) {
    CurlBuf resp = {0};
    if (search_transport_post(t, ct, ct_len, &resp) != 0) {
        long code = resp.http_code;
        free(resp.data);
        return code == 410 ? -410 : -1;
    }
    /* Still encrypted: the caller decrypts. */
    *out = resp.data;
    *out_len = resp.len;
    return 0;
}
