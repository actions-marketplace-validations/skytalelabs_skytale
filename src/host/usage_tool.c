/* The `get_usage` MCP tool and the --usage CLI action: a thin authed GET
 * against the server's /v1/usage route, relayed as the server sent it. */
#include "usage_tool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define USAGE_ROUTE "/v1/usage"
#define USAGE_TOOL_MSG_BUF 400

static void describe_failure(const CurlBuf *resp, const char *last_error,
                             char *msg, size_t msg_len) {
    if (resp->http_code)
        snprintf(msg, msg_len, "Could not fetch usage: HTTP %ld", resp->http_code);
    else
        snprintf(msg, msg_len, "Could not fetch usage: %s",
                 last_error[0] ? last_error : "request failed");
}

void usage_tool_route_url(char *url, size_t cap, const char *server_url) {
    (void)snprintf(url, cap, "%s%s", server_url, USAGE_ROUTE);
}

static const char ENTRIES[] =
    ",{\"name\":\"get_usage\","
    "\"description\":\"How much of its Skytale plan this account has used: the "
    "plan, the percent used of its credit (used_pct), when that credit "
    "resets (resets), the date a one-off free credit expires instead "
    "(expires), and where to subscribe. Returns JSON. Reading it is free.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{}}}";

const char *usage_tool_list_entries(void) {
    return ENTRIES;
}

int usage_tool_claims(JsonStr name) {
    return json_str_eq(name, "get_usage");
}

void handle_usage_tool(JsonRpcReq *req, Strbuf *out, const UsageToolDeps *deps) {
    CurlBuf resp;
    if (deps->fetch(deps->ctx, &resp) != 0 || !resp.data) {
        char msg[USAGE_TOOL_MSG_BUF];
        describe_failure(&resp, deps->last_error, msg, sizeof(msg));
        mcp_text_result(out, req->id, msg, strlen(msg));
        free(resp.data);   /* a refused read hands back its body */
        return;
    }
    mcp_text_result(out, req->id, (const char *)resp.data, resp.len);
    free(resp.data);
}

int usage_cli(const UsageToolDeps *deps) {
    CurlBuf resp;
    if (deps->fetch(deps->ctx, &resp) != 0 || !resp.data) {
        char msg[USAGE_TOOL_MSG_BUF];
        describe_failure(&resp, deps->last_error, msg, sizeof(msg));
        fprintf(deps->err, "%s\n", msg);
        free(resp.data);
        return 1;
    }
    fwrite(resp.data, 1, resp.len, deps->out);
    fputc('\n', deps->out);
    free(resp.data);
    return 0;
}
