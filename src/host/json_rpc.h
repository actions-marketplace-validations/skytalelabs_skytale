/* The JSON-RPC request an MCP client sends, and the two scans that fill it.
 * Every field is a view into the caller's buffer, which must outlive the
 * request, with escapes left verbatim (json_str_dup decodes one). */
#ifndef SKYTALE_JSON_RPC_H
#define SKYTALE_JSON_RPC_H

#include <stddef.h>
#include <stdint.h>

#include "json_scan.h"
#include "rpc_id.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    JsonRpcId id;      /* absent only when the request carried no id */
    JsonStr method;
    JsonStr params_raw; /* raw JSON string of the params object */

    JsonStr param_name;      /* tool name from tools/call */

    /* Tool-call arguments; a field the call omits keeps its default. The
     * host reads these itself; the rest are for the planner's own parse. */
    JsonStr param_dependencies;
    JsonStr param_news;             /* names to ask the news index about */
    JsonStr param_names;            /* the news tool's argument: the same names */
    JsonStr param_seen;             /* the keys of the news stories already shown */
    JsonStr param_dependencies_file; /* a manifest file read here, in place of param_dependencies */
    JsonStr param_filename;
    JsonStr param_diff;      /* a unified diff, audited for what it adds */
    JsonStr param_format;    /* "sarif"; empty or anything else is the JSON document */
    JsonStr param_code;
    JsonStr param_code_file; /* a source file read here, in place of param_code */

    /* feedback tool params */
    JsonStr param_kind;
    JsonStr param_text;
    JsonStr param_reply_to;

} JsonRpcReq;

/* Parse the top-level JSON-RPC request object. 0 on success, -1 when the
 * document is malformed or truncated. */
int json_parse_rpc(const char *buf, size_t len, JsonRpcReq *req);

/* Fill the tool-call fields from req->params_raw. Unknown or mistyped
 * members are skipped silently, leaving the defaults. */
void json_parse_tool_params(JsonRpcReq *req);

/* The request field one tool argument fills, or NULL. */
JsonStr *json_string_param(JsonRpcReq *req, JsonStr key);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_JSON_RPC_H */
