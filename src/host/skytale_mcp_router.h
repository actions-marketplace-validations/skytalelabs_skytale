/* The host's MCP surface: one JSON-RPC line in, one response line out. The host
 * answers its own tools; search, get and expand go to the planner (search with its
 * file arguments read here first), and tools/list is the planner's list plus the host's. */
#ifndef SKYTALE_MCP_ROUTER_H
#define SKYTALE_MCP_ROUTER_H

#include <stddef.h>

#include "json_rpc.h"
#include "mcp_response.h"
#include "server_probe.h"
#include "snapshot_ledger.h"
#include "snapshot_state.h"

typedef struct {
    /* The last /snapshot's advisory-data provenance: snapshot id, pull digest
     * and pull time, each "" when there is none yet. */
    SnapshotProvenance data_source;
    /* Whether that snapshot has a verified public-ledger record. A miss is
     * reported alongside the answer, which is still returned. */
    SnapshotLedgerVerdict ledger;
    /* The allowance sentence for the forwarded search (usage_notice.h); "" or NULL when none. */
    const char *usage_note;
    int has_private_key;        /* private_ctx.bin exists */
    int keys_hash_cached;       /* an X-Keys-Hash is in memory to stamp on /hop */
    int keys_uploaded;          /* the keys hash cache file exists */
    int update_pending;         /* an update landed mid-session */
    /* Whether this process has seen initialize. After restarting into an update it
     * has not, and its first answer tells the client its tools changed. */
    int *session_open;
    const char *version;
    const char *host_tools;     /* the catalogue entries of the tools the host answers */
    const char *last_error;     /* read after a failed send_keys */
    /* One authed probe of the server, whose verdict health reports. */
    ServerProbe (*probe_up)(void *ctx);
    long (*now_ms)(void *ctx);
    /* 0 when the local keys are ready; the user-facing error in err otherwise. */
    int (*ensure_keys)(void *ctx, char *err, size_t err_len);
    int (*send_keys)(void *ctx);
    int (*host_claims)(JsonStr name);
    /* NULL once the index the forwarded tools read is loaded (loading it if
     * needed), else the user-facing reason they cannot run. */
    const char *(*index_error)(void *ctx);
    void (*host_tool)(void *ctx, JsonRpcReq *req, Strbuf *out);
    /* Run `line` as a planner call: 0 with its response line appended to
     * out, -1 with the reason in err. */
    int (*forward)(void *ctx, const char *line, size_t len, Strbuf *out, char *err,
                   size_t err_cap);
    void *ctx;
} SkytaleRouter;

/* Answers one JSON-RPC line, appending the response and its newline to
 * out. A notification (no id) appends nothing. */
void skytale_router_handle_line(const SkytaleRouter *r, const char *line, size_t len, Strbuf *out);

#endif /* SKYTALE_MCP_ROUTER_H */
