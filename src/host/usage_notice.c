#include "usage_notice.h"

#include <stdio.h>

#include "json_scan.h"
#include "json_walk.h"

/* Room for the refusal's code; a longer value reads as absent, leaving the
 * generic failure line (server_error.h) to describe the reply. */
#define CODE_CAP 64

/* 1 when `obj` is the server's usage_limit_reached body. */
static int is_refusal(JsonStr obj) {
    JsonStr val;
    char code[CODE_CAP];
    return json_walk_find(obj, "error", &val) &&
           json_walk_string(val, code, sizeof(code)) &&
           strcmp(code, USAGE_NOTICE_SPENT_CODE) == 0;
}

/* The server words the refusal itself (what ran out, its cost, the link to
 * follow); the client adds nothing. */
int usage_notice_refusal(const UsageNotice *u, char *out, size_t cap) {
    out[0] = '\0';
    if (u->body_len == 0) return 0;
    JsonStr obj = {u->body, u->body_len};
    JsonStr val;
    return is_refusal(obj) && json_walk_find(obj, "message", &val) &&
           json_walk_string(val, out, cap) && out[0] != '\0';
}

size_t usage_notice_text(const UsageNotice *u, char *out, size_t cap) {
    out[0] = '\0';
    const UsageHeaders *h = &u->seen;
    if (!h->seen || h->used_pct < USAGE_NOTICE_WARN_PCT) return 0;
    (void)snprintf(out, cap, "Note: you've spent %ld%% of your Skytale credit.", h->used_pct);
    return strlen(out);
}

size_t usage_notice_sentence(const UsageNotice *u, char *out, size_t cap) {
    char refusal[USAGE_NOTICE_CAP];
    if (!usage_notice_refusal(u, refusal, sizeof(refusal))) return usage_notice_text(u, out, cap);
    (void)snprintf(out, cap, USAGE_NOTICE_LIMIT_LEAD "%s", refusal);
    return strlen(out);
}
