#include "mcp_response.h"

#include <stdlib.h>
#include <string.h>

#include "json_scan.h"
#include "json_walk.h"

/* A macro so the buffer below is sized from it. */
#define PROTOCOL_VERSION_NEWEST "2025-06-18"

/* Newest first. */
static const char *const PROTOCOL_VERSIONS[] = {
    PROTOCOL_VERSION_NEWEST, "2025-03-26", "2024-11-05",
};

const char *mcp_protocol_version(JsonStr params_raw) {
    JsonStr asked = {NULL, 0};
    /* A version too long for this buffer cannot be supported. */
    char version[sizeof(PROTOCOL_VERSION_NEWEST)];
    if (!json_walk_find(params_raw, "protocolVersion", &asked)) return PROTOCOL_VERSIONS[0];
    if (!json_walk_string(asked, version, sizeof(version))) return PROTOCOL_VERSIONS[0];
    for (size_t i = 0; i < sizeof(PROTOCOL_VERSIONS) / sizeof(PROTOCOL_VERSIONS[0]); i++)
        if (strcmp(version, PROTOCOL_VERSIONS[i]) == 0) return PROTOCOL_VERSIONS[i];
    return PROTOCOL_VERSIONS[0];
}

const char CONTENT_HEAD[] = "\"content\":[{\"type\":\"text\",\"text\":";
const char RESULT_HEAD[] = "\"result\":{";

void mcp_result_start(Strbuf *sb, JsonRpcId id) {
    sb_adds(sb, "{\"jsonrpc\":\"2.0\",\"id\":");
    rpc_id_emit(sb, id);
    sb_adds(sb, ",\"result\":");
}

void mcp_result_end(Strbuf *sb) {
    sb_addc(sb, '}');
}

void mcp_error(Strbuf *sb, JsonRpcId id, int code, const char *msg) {
    sb_adds(sb, "{\"jsonrpc\":\"2.0\",\"id\":");
    rpc_id_emit(sb, id);
    sb_adds(sb, ",\"error\":{\"code\":");
    json_emit_int(sb, code);
    sb_adds(sb, ",\"message\":");
    json_emit_cstr(sb, msg);
    sb_adds(sb, "}}");
}

/* {"content":[{"type":"text","text":"<text>", left open for the caller. */
static void content_text_open(Strbuf *sb, const char *text, size_t text_len) {
    sb_addc(sb, '{');
    sb_adds(sb, CONTENT_HEAD);
    json_emit_str(sb, text, text_len);
}

void mcp_text_result(Strbuf *sb, JsonRpcId id, const char *text, size_t text_len) {
    mcp_result_start(sb, id);
    content_text_open(sb, text, text_len);
    sb_adds(sb, "}]}");
    mcp_result_end(sb);
}

void mcp_error_text_result(Strbuf *sb, JsonRpcId id, const char *text) {
    mcp_result_start(sb, id);
    content_text_open(sb, text, strlen(text));
    sb_adds(sb, "}],\"isError\":true}");
    mcp_result_end(sb);
}


int mcp_result_text(const Strbuf *resp, Strbuf *text) {
    const char *end = resp->buf + resp->len;
    const char *at = strstr(resp->buf, RESULT_HEAD);
    if (!at) return 0;
    at += sizeof(RESULT_HEAD) - 1;
    if (strncmp(at, CONTENT_HEAD, sizeof(CONTENT_HEAD) - 1) != 0) return 0;
    JsonStr raw;
    if (!json_parse_string(at + sizeof(CONTENT_HEAD) - 1, end, &raw)) return 0;
    char *s = json_str_dup(raw);
    sb_adds(text, s);
    free(s);
    return 1;
}

