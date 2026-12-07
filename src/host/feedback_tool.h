#ifndef FEEDBACK_TOOL_H
#define FEEDBACK_TOOL_H

#include <stddef.h>
#include <stdint.h>

#include "json_rpc.h"
#include "mcp_response.h"
#include "http_egress.h"   /* CurlBuf */

/* The `feedback` MCP tool: a report the agent sends with its user's consent.
 * It is the one plaintext body the client sends (EGRESS_BODY_FEEDBACK); the
 * server stores the text without the key or the address. */

/* The injected network call. 0 when the server accepted the body; *resp is
 * initialized either way. */
typedef int (*FeedbackPost)(void *ctx, const uint8_t *body, size_t len, CurlBuf *resp);

typedef struct {
    FeedbackPost post;
    void *ctx;
    const char *client_version;
    /* The transport's reason, read when a failed post carries no HTTP code. */
    const char *last_error;
} FeedbackToolDeps;

/* The server's limits, checked locally so the agent sees a clear refusal. */
#define FEEDBACK_TEXT_MAX 4000
#define FEEDBACK_TAG_MAX 64

void feedback_tool_route_url(char *url, size_t cap, const char *server_url);

/* The comma-prefixed tools/list entry for feedback. */
const char *feedback_tool_list_entries(void);

int feedback_tool_claims(JsonStr name);

/* tools/call feedback: validate, post, and say exactly what was sent. */
void handle_feedback_tool(JsonRpcReq *req, Strbuf *out, const FeedbackToolDeps *deps);

#endif /* FEEDBACK_TOOL_H */
