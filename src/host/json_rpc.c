#include "json_rpc.h"

#include <string.h>

#include "json_walk.h"

#define DEFAULT_MAX_RESULTS 10
#define DEFAULT_MAX_TOKENS 500

/* The defaults a handler reads when the tool call names none of them. */
static void rpc_defaults(JsonRpcReq *req) {
    memset(req, 0, sizeof(*req));
}

/* Record one value's span undecoded; the named tool scans it later. */
static const char *capture_raw(const char *p, const char *end, JsonStr *out) {
    const char *past = json_skip_value(p, end);
    if (!past) return NULL;
    out->ptr = p;
    out->len = (size_t)(past - p);
    return past;
}

/* A string or null id is as legal as a number (JSON-RPC 2.0 section 4): it is
 * kept raw and echoed verbatim. No other atom is, so none reaches our reply. */
static const char *rpc_id_member(const char *p, const char *end, JsonRpcId *out) {
    int64_t number;
    const char *past = json_parse_int(p, end, &number);
    if (past) {
        *out = rpc_id_number(number);
        return past;
    }
    JsonStr raw;
    past = capture_raw(p, end, &raw);
    if (!past || (*p != '"' && !json_str_eq(raw, "null"))) return NULL;
    *out = rpc_id_raw(raw);
    return past;
}

static const char *rpc_member(void *ctx, JsonStr key, const char *p,
                              const char *end) {
    JsonRpcReq *req = (JsonRpcReq *)ctx;
    if (json_str_eq(key, "id")) return rpc_id_member(p, end, &req->id);
    if (json_str_eq(key, "method")) return json_parse_string(p, end, &req->method);
    if (json_str_eq(key, "params")) return capture_raw(p, end, &req->params_raw);
    return json_skip_value(p, end);
}

int json_parse_rpc(const char *buf, size_t len, JsonRpcReq *req) {
    rpc_defaults(req);
    /* A request without its closing brace is rejected as truncated. */
    JsonObjectEnd end = json_object_members(buf, buf + len, rpc_member, req);
    return end == JSON_OBJECT_CLOSED ? 0 : -1;
}

JsonStr *json_string_param(JsonRpcReq *req, JsonStr key) {
    static const struct { const char *name; size_t off; } ROWS[] = {
        {"dependencies", offsetof(JsonRpcReq, param_dependencies)},
        {"news", offsetof(JsonRpcReq, param_news)},
        {"names", offsetof(JsonRpcReq, param_names)},
        {"seen", offsetof(JsonRpcReq, param_seen)},
        {"dependencies_file", offsetof(JsonRpcReq, param_dependencies_file)},
        {"filename", offsetof(JsonRpcReq, param_filename)},
        {"diff", offsetof(JsonRpcReq, param_diff)},
        {"format", offsetof(JsonRpcReq, param_format)},
        {"code", offsetof(JsonRpcReq, param_code)},
        {"code_file", offsetof(JsonRpcReq, param_code_file)},
        {"kind", offsetof(JsonRpcReq, param_kind)},
        {"text", offsetof(JsonRpcReq, param_text)},
        {"reply_to", offsetof(JsonRpcReq, param_reply_to)},
    };
    for (size_t i = 0; i < sizeof(ROWS) / sizeof(ROWS[0]); i++)
        if (json_str_eq(key, ROWS[i].name)) return (JsonStr *)((char *)req + ROWS[i].off);
    return NULL;
}


/* One tools/call argument. An unknown key is skipped; a known key of the
 * wrong type abandons the object, leaving the defaults in place. */
static const char *argument_member(void *ctx, JsonStr key, const char *p,
                                   const char *end) {
    JsonRpcReq *req = (JsonRpcReq *)ctx;
    JsonStr *str = json_string_param(req, key);
    if (str) return json_parse_string(p, end, str);
    return json_skip_value(p, end);
}

typedef struct {
    JsonRpcReq *req;
    JsonStr arguments_raw;
} ToolParamsScan;

static const char *tool_member(void *ctx, JsonStr key, const char *p,
                               const char *end) {
    ToolParamsScan *scan = (ToolParamsScan *)ctx;
    if (json_str_eq(key, "name"))
        return json_parse_string(p, end, &scan->req->param_name);
    if (json_str_eq(key, "arguments"))
        return capture_raw(p, end, &scan->arguments_raw);
    return json_skip_value(p, end);
}

void json_parse_tool_params(JsonRpcReq *req) {
    ToolParamsScan scan = {req, {NULL, 0}};
    const char *params = req->params_raw.ptr;
    if (json_object_members(params, params + req->params_raw.len,
                            tool_member, &scan) == JSON_OBJECT_MALFORMED)
        return;
    if (!scan.arguments_raw.ptr) return;
    json_object_members(scan.arguments_raw.ptr,
                        scan.arguments_raw.ptr + scan.arguments_raw.len,
                        argument_member, req);
}
