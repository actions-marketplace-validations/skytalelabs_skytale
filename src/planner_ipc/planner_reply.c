#include "planner_reply.h"

#include <string.h>

#include "json_scan.h"
#include "json_walk.h"

/* Past the string whose opening quote is at line[i]: the index of its
 * closing quote, or len when it never closes. */
static size_t string_end(const char *line, size_t len, size_t i) {
    for (i++; i < len; i++) {
        if (line[i] == '\\') i++;
        else if (line[i] == '"') return i;
    }
    return len;
}

/* 1 when the object at line[0] closes exactly at its last byte; the JSON skipper
 * alone accepts a truncated object. */
static int closes_at_end(const char *line, size_t len) {
    int depth = 0;
    for (size_t i = 0; i < len; i++) {
        char c = line[i];
        if (c == '"') i = string_end(line, len, i);
        else if (c == '{' || c == '[') depth++;
        else if ((c == '}' || c == ']') && --depth == 0) return i == len - 1;
    }
    return 0;
}

/* Room for "2.0" and its terminator; a longer "jsonrpc" value does not fit,
 * which json_walk_string reports as a failure and we refuse. */
#define JSONRPC_VERSION_BUF_LEN 8

int planner_reply_ok(const char *line, size_t len, JsonRpcId id) {
    if (!line || len < 2 || line[0] != '{') return 0;
    if (memchr(line, '\n', len) || memchr(line, '\r', len)) return 0;
    const char *end = line + len;
    if (!closes_at_end(line, len) || json_skip_value(line, end) != end) return 0;
    JsonStr doc = {line, len}, version, got;
    char v[JSONRPC_VERSION_BUF_LEN];
    if (!json_walk_find(doc, "jsonrpc", &version) || !json_walk_string(version, v, sizeof(v)) ||
        strcmp(v, "2.0") != 0)
        return 0;
    return json_walk_find(doc, "id", &got) && rpc_id_matches(id, got);
}
