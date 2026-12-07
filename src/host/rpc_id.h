/* A JSON-RPC request id. JSON-RPC 2.0 and the MCP spec's RequestId both
 * allow a number, a string or null, and hosts do send UUID-style strings, so
 * a string or null id is kept as the bytes the host wrote and echoed back
 * unchanged rather than being read as an integer. Absent is its own state:
 * that request is a notification and gets no reply, which a numeric sentinel
 * could not tell apart from a negative id the host chose. */
#ifndef SKYTALE_RPC_ID_H
#define SKYTALE_RPC_ID_H

#include <stdint.h>
#include <string.h>

#include "json_scan.h"
#include "strbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    RPC_ID_ABSENT = 0, /* no id member: a notification */
    RPC_ID_NUMBER,     /* a numeric id, or one invented in process */
    RPC_ID_RAW,        /* a string or null id, as the host wrote it */
} RpcIdKind;

typedef struct {
    RpcIdKind kind;
    int64_t number;
    JsonStr raw; /* RPC_ID_RAW only; a view into the request buffer */
} JsonRpcId;

static inline JsonRpcId rpc_id_absent(void) {
    JsonRpcId id;
    memset(&id, 0, sizeof(id));
    return id;
}

static inline JsonRpcId rpc_id_number(int64_t n) {
    JsonRpcId id = rpc_id_absent();
    id.kind = RPC_ID_NUMBER;
    id.number = n;
    return id;
}

static inline JsonRpcId rpc_id_raw(JsonStr raw) {
    JsonRpcId id = rpc_id_absent();
    id.kind = RPC_ID_RAW;
    id.raw = raw;
    return id;
}

static inline int rpc_id_present(JsonRpcId id) {
    return id.kind != RPC_ID_ABSENT;
}

/* The id as a reply writes it. An absent id is written as null, which is
 * what JSON-RPC 2.0 asks of an error about a request whose id was never
 * read. */
static inline void rpc_id_emit(Strbuf *sb, JsonRpcId id) {
    if (id.kind == RPC_ID_NUMBER) json_emit_int(sb, id.number);
    else if (id.kind == RPC_ID_RAW) sb_add(sb, id.raw.ptr, id.raw.len);
    else sb_adds(sb, "null");
}

/* 1 when `got`, the raw id of a reply, is the id `want` was sent as. A raw
 * id is compared by its bytes, since that is what the peer was handed. */
static inline int rpc_id_matches(JsonRpcId want, JsonStr got) {
    if (want.kind == RPC_ID_RAW)
        return got.len == want.raw.len && memcmp(got.ptr, want.raw.ptr, got.len) == 0;
    int64_t n;
    return want.kind == RPC_ID_NUMBER &&
           json_parse_int(got.ptr, got.ptr + got.len, &n) != NULL && n == want.number;
}

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_RPC_ID_H */
