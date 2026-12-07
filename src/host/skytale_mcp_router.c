#include "skytale_mcp_router.h"

#include <stdio.h>
#include <string.h>

#include "client_product.h"
#include "mcp_catalog_skytale.h"
#include "mcp_text_note.h"
#include "planner_reply.h"
#include "mcp_tool_args.h"
#include "skytale_path_arg.h"
#include "skytale_search_mode.h"

#define PRODUCT CLIENT_PRODUCT_SKYTALE

/* serverInfo names Skytale and the release this process runs. */
static void method_initialize(const SkytaleRouter *r, JsonRpcReq *req, Strbuf *out) {
    mcp_result_start(out, req->id);
    sb_adds(out, "{\"protocolVersion\":\"");
    sb_adds(out, mcp_protocol_version(req->params_raw));
    sb_adds(out, "\",\"capabilities\":{\"tools\":{\"listChanged\":true}},"
                 "\"serverInfo\":{\"name\":\"");
    sb_adds(out, client_product_name(PRODUCT));
    sb_adds(out, "\",\"version\":");
    json_emit_cstr(out, r->version ? r->version : "");
    sb_adds(out, "}}");
    mcp_result_end(out);
}

#define TOOLS_OPEN "{\"tools\":["
#define TOOLS_CLOSE "]}"
/* Room for the reason a forward to the planner failed. */
#define FORWARD_ERR_CAP 256

/* Where the planner's entries end in its tools/list reply at out[before..), or
 * 0 when that reply is not the list this request asked for. */
static size_t planner_tools_end(const Strbuf *out, size_t before, JsonRpcId id) {
    static const char tail[] = TOOLS_CLOSE "}";
    const size_t len = out->len - before, tail_len = sizeof(tail) - 1;
    const char *reply = out->buf + before;
    Strbuf head;
    sb_init(&head);
    mcp_result_start(&head, id);
    sb_adds(&head, TOOLS_OPEN "{");
    const int listed = len >= head.len + tail_len && memcmp(reply, head.buf, head.len) == 0 &&
                       memcmp(reply + len - tail_len, tail, tail_len) == 0 &&
                       planner_reply_ok(reply, len, id);
    sb_free(&head);
    return listed ? out->len - tail_len : 0;
}

/* The planner lists the tools it answers; the host adds its own after them.
 * With no usable planner reply the host lists its own alone. */
static void method_tools_list(const SkytaleRouter *r, JsonRpcReq *req, Strbuf *out,
                              const char *line, size_t len) {
    char err[FORWARD_ERR_CAP];
    Strbuf own;
    sb_init(&own);
    skytale_catalog_host_tools(&own);
    sb_adds(&own, r->host_tools);
    const size_t before = out->len;
    size_t end = 0;
    if (r->forward(r->ctx, line, len, out, err, sizeof(err)) == 0) {
        if (out->len > before && out->buf[out->len - 1] == '\n') out->len--;
        end = planner_tools_end(out, before, req->id);
    }
    if (end) {
        out->len = end;
        sb_adds(out, sb_cstr(&own));
    } else {
        out->len = before;
        mcp_result_start(out, req->id);
        sb_adds(out, TOOLS_OPEN);
        sb_adds(out, sb_cstr(&own) + 1);
    }
    sb_adds(out, TOOLS_CLOSE);
    mcp_result_end(out);
    sb_free(&own);
}

static void method_null(const SkytaleRouter *r, JsonRpcReq *req, Strbuf *out) {
    (void)r;
    mcp_result_start(out, req->id);
    sb_adds(out, "null");
    mcp_result_end(out);
}

/* Always uploads: the upload's own key verification round trip is the
 * active-session check. */
static void tool_connect(const SkytaleRouter *r, JsonRpcReq *req, Strbuf *out) {
    char err[256] = {0};
    if (r->ensure_keys(r->ctx, err, sizeof(err)) != 0) {
        mcp_tool_text(out, req->id, err);
        return;
    }
    if (r->send_keys(r->ctx) != 0) {
        char msg[600];
        (void)snprintf(msg, sizeof(msg), "Error: %s",
                       r->last_error[0] ? r->last_error : "failed to send keys");
        mcp_tool_text(out, req->id, msg);
        return;
    }
    mcp_tool_text(out, req->id, "Encrypted session established.");
}

static void tool_health(const SkytaleRouter *r, JsonRpcReq *req, Strbuf *out) {
    long t0 = r->now_ms(r->ctx);
    ServerProbe probe = r->probe_up(r->ctx);
    long ms = r->now_ms(r->ctx) - t0;
    char msg[256];
    (void)snprintf(msg, sizeof(msg),
                   "server: %s\nencryption_local: %s\nkeys_hash_cached: %s\nlatency: %ldms",
                   server_probe_word(probe),
                   r->has_private_key ? "ready" : "not ready",
                   r->keys_hash_cached ? "yes" : "no", ms);
    mcp_tool_text(out, req->id, msg);
}

static void tool_info(const SkytaleRouter *r, JsonRpcReq *req, Strbuf *out) {
    McpInfoState state = {.has_local_keys = r->has_private_key,
                          .keys_uploaded = r->keys_uploaded, .version = r->version,
                          .update_pending = r->update_pending,
                          .snapshot_id = r->data_source.id,
                          .pull_digest = r->data_source.digest,
                          .pulled_at = r->data_source.pulled_at,
                          .ledger_status = snapshot_ledger_status(r->ledger)};
    char msg[8192];
    int n = skytale_catalog_info_text(msg, sizeof(msg), &state);
    mcp_text_result(out, req->id, msg, (size_t)n);
}

static void relay_to_planner(const SkytaleRouter *r, JsonRpcReq *req, const char *line,
                             size_t len, Strbuf *out) {
    char err[FORWARD_ERR_CAP];
    size_t before = out->len;
    if (r->forward(r->ctx, line, len, out, err, sizeof(err)) == 0) {
        /* The response line is the planner's; the stream owes it a newline. */
        if (out->len > before && out->buf[out->len - 1] == '\n') out->len--;
        if (planner_reply_ok(out->buf + before, out->len - before, req->id)) return;
        (void)snprintf(err, sizeof(err), "the planner's answer was not a reply to this request");
    }
    out->len = before;
    mcp_error(out, req->id, -32603, err[0] ? err : "planner unavailable");
}

/* A tool that needs the index is answered here when there is none, with the
 * reason and the remedy. */
static void relay_index_tool(const SkytaleRouter *r, JsonRpcReq *req, const char *line,
                             size_t len, Strbuf *out) {
    const char *why = r->index_error(r->ctx);
    if (why) mcp_text_result(out, req->id, why, strlen(why));
    else relay_to_planner(r, req, line, len, out);
}

/* 1 when `s` can be spliced into a JSON string unescaped; the usage sentence
 * may carry the server's refusal verbatim. */
static int needs_no_escaping(const char *s) {
    for (; *s; s++)
        if (*s == '"' || *s == '\\' || (unsigned char)*s < ' ') return 0;
    return 1;
}

/* The host's note on this answer: the ledger miss, then the allowance note.
 * Bare for a document, escaped for prose; each empty when there is nothing to say. */
static void answer_note(const SkytaleRouter *r, Strbuf *sentence, Strbuf *escaped) {
    const char *ledger = snapshot_ledger_note_sentence(r->ledger);
    const char *usage = r->usage_note && needs_no_escaping(r->usage_note) ? r->usage_note : "";
    if (ledger) {
        sb_adds(sentence, ledger);
        sb_adds(escaped, snapshot_ledger_note_escaped(r->ledger));
    }
    if (!*usage) return;
    sb_adds(sentence, ledger ? " " : "");
    sb_adds(escaped, ledger ? " " : "\\n\\n");
    sb_adds(sentence, usage);
    sb_adds(escaped, usage);
}

/* The planner sees neither the ledger nor the allowance headers, so the host adds the
 * note: inside a document answer (json, sarif), appended to prose (mcp_text_note.h). */
static void note_the_answer(const SkytaleRouter *r, const JsonRpcReq *req, size_t before,
                            Strbuf *out) {
    Strbuf sentence, escaped;
    sb_init(&sentence);
    sb_init(&escaped);
    answer_note(r, &sentence, &escaped);
    McpNoteCarry carried = MCP_NOTE_NOT_A_DOCUMENT;
    if (skytale_search_mode(req) != SKYTALE_SEARCH_CODE)
        carried = mcp_text_note_carry(out, before, sb_cstr(&sentence),
                                      json_str_eq(req->param_format, "sarif"));
    if (carried == MCP_NOTE_NOT_A_DOCUMENT)
        (void)mcp_text_note_append(out, before, sb_cstr(&escaped));
    sb_free(&sentence);
    sb_free(&escaped);
}

/* search, with its file arguments read here first (skytale_path_arg.h): the
 * planner can open no file. */
static void relay_search(const SkytaleRouter *r, JsonRpcReq *req, const char *line, size_t len,
                         Strbuf *out) {
    Strbuf call;
    sb_init(&call);
    size_t before = out->len;
    SkytalePathArg arg = skytale_path_arg_inline(line, len, req, &call, out);
    if (arg == SKYTALE_PATH_ARG_NONE) relay_index_tool(r, req, line, len, out);
    else if (arg == SKYTALE_PATH_ARG_INLINED) relay_index_tool(r, req, call.buf, call.len, out);
    sb_free(&call);
    note_the_answer(r, req, before, out);
}

static void method_tools_call(const SkytaleRouter *r, JsonRpcReq *req, Strbuf *out,
                              const char *line, size_t len) {
    json_parse_tool_params(req);
    const SkytaleToolRow *row = skytale_catalog_tool_find(req->param_name);
    if (!row) {
        if (r->host_claims(req->param_name)) r->host_tool(r->ctx, req, out);
        else mcp_error(out, req->id, -32601, "Unknown tool");
        return;
    }
    switch (row->id) {
    case MCP_TOOL_SKYTALE_SEARCH: relay_search(r, req, line, len, out); break;
    case MCP_TOOL_GET:
    case MCP_TOOL_EXPAND: relay_index_tool(r, req, line, len, out); break;
    case MCP_TOOL_CONNECT: tool_connect(r, req, out); break;
    case MCP_TOOL_HEALTH: tool_health(r, req, out); break;
    default: tool_info(r, req, out); break;   /* MCP_TOOL_INFO */
    }
}

/* A request before any initialize means this process restarted into an update,
 * so the client is told to fetch its tool list again before the answer. */
void skytale_router_handle_line(const SkytaleRouter *r, const char *line, size_t len, Strbuf *out) {
    JsonRpcReq req;
    if (json_parse_rpc(line, len, &req) != 0) {
        mcp_error(out, rpc_id_absent(), -32700, "Parse error");
        sb_addc(out, '\n');
        return;
    }
    if (!rpc_id_present(req.id)) return;
    if (!*r->session_open && !json_str_eq(req.method, "initialize"))
        sb_adds(out, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n");
    *r->session_open = 1;
    if (json_str_eq(req.method, "initialize")) method_initialize(r, &req, out);
    else if (json_str_eq(req.method, "tools/list")) method_tools_list(r, &req, out, line, len);
    else if (json_str_eq(req.method, "tools/call")) method_tools_call(r, &req, out, line, len);
    else if (json_str_eq(req.method, "notifications/initialized") ||
             json_str_eq(req.method, "notifications/cancelled")) method_null(r, &req, out);
    else mcp_error(out, req.id, -32601, "Method not found");
    sb_addc(out, '\n');
}
