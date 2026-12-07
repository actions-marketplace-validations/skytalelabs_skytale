/* A cursor over a JSON object or array, stepping one member or element at a
 * time. It views the caller's buffer; keys and values keep escapes verbatim
 * (json_walk_text decodes one). */
#ifndef SKYTALE_JSON_WALK_H
#define SKYTALE_JSON_WALK_H

#include <stddef.h>

#include "json_scan.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A scan position inside one JSON value's span. `close` is the matching
 * bracket; the other bracket reads as malformed. */
typedef struct {
    const char *p;
    const char *end;
    char close;
} JsonWalk;

/* What one step found: an item, the closing bracket, the buffer's end
 * (truncated), or an item that does not parse. */
typedef enum {
    JSON_WALK_ITEM = 1,
    JSON_WALK_CLOSED = 0,
    JSON_WALK_EXHAUSTED = 2,
    JSON_WALK_MALFORMED = -1,
} JsonWalkStep;

JsonWalk json_walk(JsonStr value);

/* Past the opening `bracket`; 0, cursor unmoved, when the span lacks it. */
int json_walk_open(JsonWalk *w, char bracket);


/* The next object member's raw key and value spans. */
JsonWalkStep json_walk_member(JsonWalk *w, JsonStr *key, JsonStr *val);

/* The value of `name` in `obj`, or 0 when absent or the object is malformed. */
int json_walk_find(JsonStr obj, const char *name, JsonStr *val);

/* Raw text unescaped into out as a C string; 0 when it does not fit. */
int json_walk_text(JsonStr raw, char *out, size_t cap);

/* A JSON string value's content into out; 0 for a non-string or no fit. */
int json_walk_string(JsonStr val, char *out, size_t cap);


/* What json_object_members stopped on. */
typedef enum {
    JSON_OBJECT_CLOSED = 0,    /* the closing brace */
    JSON_OBJECT_EXHAUSTED = 1, /* ran out of buffer first (truncated) */
    JSON_OBJECT_MALFORMED = -1,
} JsonObjectEnd;

/* Called per member with p at its value and `end` at the end of the
 * document. Returns the position past the value, or NULL to abandon. */
typedef const char *(*JsonMemberFn)(void *ctx, JsonStr key, const char *p,
                                    const char *end);

/* Hand each member of the object at p to `fn`. */
JsonObjectEnd json_object_members(const char *p, const char *end,
                                  JsonMemberFn fn, void *ctx);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_JSON_WALK_H */
