/* What the host lets through of a planner's answer to your MCP client: one
 * JSON-RPC 2.0 response on one line, with the id the client sent. Anything else
 * is replaced by an error, so the planner cannot answer an unasked request or
 * slip in messages of its own. */
#ifndef SKYTALE_PLANNER_REPLY_H
#define SKYTALE_PLANNER_REPLY_H

#include <stddef.h>
#include <stdint.h>

#include "rpc_id.h"

/* 1 when [line, line + len) is exactly one JSON-RPC response object for
 * request `id`: no raw newline or carriage return anywhere, nothing after
 * the object, "jsonrpc":"2.0", and an "id" equal to `id`. */
int planner_reply_ok(const char *line, size_t len, JsonRpcId id);

#endif /* SKYTALE_PLANNER_REPLY_H */
