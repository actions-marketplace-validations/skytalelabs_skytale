/* The client's JSON reader and emitter. Every escaping writer uses
 * json_escape_seq. The reader allocates nothing: a JsonStr is a view into
 * the caller's buffer with escapes verbatim. A malformed document returns NULL. */
#ifndef SKYTALE_JSON_SCAN_H
#define SKYTALE_JSON_SCAN_H

#include <stddef.h>
#include <stdint.h>

#include "strbuf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A string view into the input buffer. */
typedef struct {
    const char *ptr;
    size_t len;
} JsonStr;

int json_str_eq(JsonStr s, const char *lit);

/* The escape sequence for `c`, or NULL when written as itself. The result
 * may point into `hex`, scratch for the \u00xx form. */
const char *json_escape_seq(unsigned char c, char *hex, size_t hex_size);

/* The escaped bytes without the quotes. */
void json_emit_escaped(Strbuf *sb, const char *s, size_t len);

void json_emit_str(Strbuf *sb, const char *s, size_t len);
void json_emit_cstr(Strbuf *sb, const char *s);
void json_emit_int(Strbuf *sb, int64_t v);

void json_skip_ws(const char **p, const char *end);

/* Past one JSON value (string, number, object, array, true, false,
 * null), or NULL on error. */
const char *json_skip_value(const char *p, const char *end);

/* Past the closing quote of the string at p, filling s with its raw
 * content. p must point at the opening quote. */
const char *json_parse_string(const char *p, const char *end, JsonStr *s);

/* Past an integer, or NULL when the value is not one. Empty digits and
 * int64 overflow are rejected. */
const char *json_parse_int(const char *p, const char *end, int64_t *v);


/* Fills `key` and returns the position after the colon and whitespace;
 * NULL when malformed. */
const char *json_member_key(const char *p, const char *end, JsonStr *key);

/* Decode 4 hex digits at h into *v. Returns 0 if any is not hex. */
int json_hex4(const char *h, unsigned *v);

/* Write cp as UTF-8 at dst (at most 4 bytes). Returns bytes written. */
size_t json_utf8_encode(unsigned cp, char *dst);

/* Unescape a JSON string in place, \uXXXX and surrogate pairs decoded to
 * UTF-8. Returns the new length (always <= len). */
size_t json_unescape(char *s, size_t len);

/* A JsonStr as a NUL-terminated heap string, unescaped; never NULL. */
char *json_str_dup(JsonStr s);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_JSON_SCAN_H */
