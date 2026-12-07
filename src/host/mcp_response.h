/* The MCP response envelope written on stdout for one JSON-RPC id, its
 * reader, and the protocol version initialize answers with. */
#ifndef SKYTALE_MCP_RESPONSE_H
#define SKYTALE_MCP_RESPONSE_H

#include <stddef.h>
#include <stdint.h>

#include "json_scan.h"
#include "rpc_id.h"
#include "strbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The protocol version for an initialize: the one requested when
 * supported, else the newest supported. */
const char *mcp_protocol_version(JsonStr params_raw);

/* Fixed spellings shared by the builders and readers. */
extern const char CONTENT_HEAD[];   /* "content":[{"type":"text","text": */
extern const char RESULT_HEAD[];    /* "result":{ */

/* {"jsonrpc":"2.0","id":<id>,"result": ... the caller appends the result
 * value, then closes with mcp_result_end. */
void mcp_result_start(Strbuf *sb, JsonRpcId id);
void mcp_result_end(Strbuf *sb);

void mcp_error(Strbuf *sb, JsonRpcId id, int code, const char *msg);

/* A tools/call text result: {"content":[{"type":"text","text":"..."}]} */
void mcp_text_result(Strbuf *sb, JsonRpcId id, const char *text, size_t text_len);

/* The same with "isError":true: the tool did not run and `text` says why. */
void mcp_error_text_result(Strbuf *sb, JsonRpcId id, const char *text);


/* The response's text content, unescaped, appended to `text`; 0 when it has
 * none. `resp` must be NUL-terminated. */
int mcp_result_text(const Strbuf *resp, Strbuf *text);


#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_MCP_RESPONSE_H */
