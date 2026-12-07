#include "json_walk.h"

#include <string.h>

JsonWalk json_walk(JsonStr value) {
    JsonWalk w = {value.ptr, value.ptr + value.len, '\0'};
    return w;
}

int json_walk_open(JsonWalk *w, char bracket) {
    const char *p = w->p;
    json_skip_ws(&p, w->end);
    if (p >= w->end || *p != bracket) return 0;
    w->p = p + 1;
    w->close = bracket == '{' ? '}' : ']';
    return 1;
}

/* Past whitespace and commas to the next item or this container's closing
 * bracket. Repeated commas are accepted: `{,,"a":1,,}` is one member. */
static JsonWalkStep at_item(JsonWalk *w) {
    for (;;) {
        json_skip_ws(&w->p, w->end);
        if (w->p >= w->end) return JSON_WALK_EXHAUSTED;
        if (*w->p == w->close) return JSON_WALK_CLOSED;
        if (*w->p != ',') return JSON_WALK_ITEM;
        w->p++;
    }
}

/* The raw span of the value at the cursor, which moves past it. A value
 * that consumes no bytes is malformed, so a caller's loop cannot spin. */
static JsonWalkStep read_value(JsonWalk *w, JsonStr *val) {
    json_skip_ws(&w->p, w->end);
    const char *past = json_skip_value(w->p, w->end);
    if (!past || past == w->p) return JSON_WALK_MALFORMED;
    val->ptr = w->p;
    val->len = (size_t)(past - w->p);
    w->p = past;
    return JSON_WALK_ITEM;
}


JsonWalkStep json_walk_member(JsonWalk *w, JsonStr *key, JsonStr *val) {
    JsonWalkStep at = at_item(w);
    if (at != JSON_WALK_ITEM) return at;
    const char *past_key = json_member_key(w->p, w->end, key);
    if (!past_key) return JSON_WALK_MALFORMED;
    w->p = past_key;
    return read_value(w, val);
}

int json_walk_find(JsonStr obj, const char *name, JsonStr *val) {
    JsonWalk w = json_walk(obj);
    if (!json_walk_open(&w, '{')) return 0;
    JsonStr key;
    while (json_walk_member(&w, &key, val) == JSON_WALK_ITEM)
        if (json_str_eq(key, name)) return 1;
    return 0;
}

int json_walk_text(JsonStr raw, char *out, size_t cap) {
    if (raw.len >= cap) return 0;
    memcpy(out, raw.ptr, raw.len);
    out[json_unescape(out, raw.len)] = '\0';
    return 1;
}

int json_walk_string(JsonStr val, char *out, size_t cap) {
    JsonStr raw;
    return json_parse_string(val.ptr, val.ptr + val.len, &raw) != NULL &&
           json_walk_text(raw, out, cap);
}


/* at_item never reports malformed; the key read below does. */
static JsonObjectEnd object_end(JsonWalkStep step) {
    return step == JSON_WALK_CLOSED ? JSON_OBJECT_CLOSED : JSON_OBJECT_EXHAUSTED;
}

/* The callback reads each value and the walk resumes where it stopped, so
 * a value the callback only partly reads (a float `id`) leaves the
 * document malformed. */
JsonObjectEnd json_object_members(const char *p, const char *end,
                                  JsonMemberFn fn, void *ctx) {
    JsonWalk w = {p, end, '\0'};
    if (!json_walk_open(&w, '{')) return JSON_OBJECT_MALFORMED;
    for (;;) {
        JsonWalkStep step = at_item(&w);
        if (step != JSON_WALK_ITEM) return object_end(step);
        JsonStr key;
        const char *value = json_member_key(w.p, w.end, &key);
        if (!value) return JSON_OBJECT_MALFORMED;
        w.p = fn(ctx, key, value, w.end);
        if (!w.p) return JSON_OBJECT_MALFORMED;
    }
}
