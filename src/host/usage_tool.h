#ifndef USAGE_TOOL_H
#define USAGE_TOOL_H

#include <stddef.h>
#include <stdio.h>

#include "json_rpc.h"
#include "mcp_response.h"
#include "http_egress.h"   /* CurlBuf */

/* The allowance readout: the `get_usage` tool and --usage, a thin authed GET of
 * /v1/usage. Reading it is free, so checking what is left never spends it. */

/* The one network call this module makes, injected. 0 when the read happened;
 * *resp is initialized either way, and its http_code or `last_error` names a failure. */
typedef int (*UsageFetch)(void *ctx, CurlBuf *resp);

/* out/err take the CLI readout and its failure line; last_error is the transport's
 * reason when a failed fetch has no HTTP code. All three belong to the caller. */
typedef struct {
    UsageFetch fetch;
    void *ctx;
    FILE *out;
    FILE *err;
    const char *last_error;
} UsageToolDeps;

/* "<server_url>/v1/usage", with no query: the API key names the account. */
void usage_tool_route_url(char *url, size_t cap, const char *server_url);

/* The comma-prefixed tools/list entry for get_usage. */
const char *usage_tool_list_entries(void);

/* True when `name` is the tool this module handles. */
int usage_tool_claims(JsonStr name);

/* tools/call get_usage: read /v1/usage and relay its JSON. */
void handle_usage_tool(JsonRpcReq *req, Strbuf *out, const UsageToolDeps *deps);

/* --usage: print the same readout. Returns the process exit code; caller
 * owns the egress cleanup. */
int usage_cli(const UsageToolDeps *deps);

#endif /* USAGE_TOOL_H */
