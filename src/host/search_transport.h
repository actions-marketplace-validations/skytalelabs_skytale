/* The /hop transport: a lazily opened channel, the identity each request
 * carries, the snapshot each reply is checked against, and the error line a
 * refused search leaves. No network symbol: the egress module performs every
 * transfer. */
#ifndef SKYTALE_SEARCH_TRANSPORT_H
#define SKYTALE_SEARCH_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#include "client_identity.h"
#include "client_product.h"
#include "search_channel.h"
#include "http_egress.h"
#include "snapshot_state.h"

/* The transfer; egress_conn_perform in the shipped client. */
typedef CURLcode (*SearchPerform)(EgressConn *conn, const EgressRequest *req,
                               CurlBuf *resp);


typedef struct {
    SearchChannel ch;                   /* keep-alive conn, URL, header set, deadline */
    const ClientIdentity *identity;  /* api key, keys hash, server url, uuid */
    SnapshotState *snapshot;         /* the hash each answer is checked against */
    const char *version;             /* X-Client-Version's value */
    ClientProduct product;           /* whose config path and installer an error line names */
    char *last_error;                /* borrowed sink for a refused search's line */
    size_t last_error_cap;
    SearchPerform perform;
} SearchTransport;

#define SEARCH_TRANSPORT_INIT { .ch = SEARCH_CHANNEL_INIT }

/* Open the channel and set its headers, once. `ch.conn` stays NULL when
 * the open failed. */
void search_transport_open(SearchTransport *t);

/* Rebuild the headers and expected snapshot after the keys hash or
 * snapshot hash changes. */
void search_transport_restamp(SearchTransport *t);

/* POST an encrypted body to /hop (`ctx` is the SearchTransport). 0 on a 200;
 * -1 with last_error set otherwise. */
int search_transport_post(void *ctx, const uint8_t *body, size_t body_len,
                       CurlBuf *resp);

/* A post whose reply the caller frees. -410 on a 410 reply, -1 on any
 * other failure. */
int search_transport_fetch(SearchTransport *t, const uint8_t *ct, size_t ct_len,
                        uint8_t **out, size_t *out_len);

/* The user-facing error: the server's "error" field, else a message keyed
 * by status, with `fallback` naming the operation. */
void search_transport_set_error(const SearchTransport *t, const CurlBuf *resp,
                             const char *fallback);

#endif /* SKYTALE_SEARCH_TRANSPORT_H */
