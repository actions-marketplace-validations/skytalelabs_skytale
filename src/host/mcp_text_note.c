#include "mcp_text_note.h"

#include <stdio.h>
#include <string.h>

#include "json_walk.h"
#include "mcp_response.h"
#include "usage_notice.h"

/* A quote inside the escaped text copy, and in the raw structuredContent copy. */
#define TEXT_QUOTE "\\\""
#define RAW_QUOTE "\""

/* Room for the ledger sentence plus the server's allowance notice. */
#define NOTE_MEMBER_CAP (768 + USAGE_NOTICE_SENTENCE_CAP)

/* The offset of the closing quote of the JSON string at `open`, honouring
 * escapes; 0 when it has none inside the region. */
static size_t string_close(const char *open, size_t len) {
    for (size_t i = 1; i < len; i++) {
        if (open[i] == '\\') {
            i++;
            continue;
        }
        if (open[i] == '"') return i;
    }
    return 0;
}

/* The text content's opening quote, or NULL when the region is not a text result. */
static const char *text_open(char *region) {
    const char *at = strstr(region, RESULT_HEAD);
    if (!at) return NULL;
    at += strlen(RESULT_HEAD);
    if (strncmp(at, CONTENT_HEAD, strlen(CONTENT_HEAD)) != 0) return NULL;
    at += strlen(CONTENT_HEAD);
    return *at == '"' ? at : NULL;
}

static void note_splice(Strbuf *out, size_t at, const char *s) {
    size_t len = strlen(s);
    sb_ensure(out, len);
    memmove(out->buf + at + len, out->buf + at, out->len - at);
    memcpy(out->buf + at, s, len);
    out->len += len;
}

/* The offset of the text content's closing quote, or 0 when the region
 * is not a text result whose string ends inside it. */
static size_t text_close(Strbuf *out, size_t from, size_t *open_at) {
    const char *open = text_open(sb_cstr(out) + from);
    if (!open) return 0;
    size_t at = (size_t)(open - out->buf);
    size_t close = string_close(open, out->len - at);
    if (!close) return 0;
    *open_at = at;
    return at + close;
}

int mcp_text_note_append(Strbuf *out, size_t from, const char *escaped_note) {
    if (!escaped_note || !*escaped_note || from >= out->len) return 0;
    size_t open_at = 0;
    size_t insert = text_close(out, from, &open_at);
    if (!insert) return 0;
    note_splice(out, insert, escaped_note);
    return 1;
}

/* Offsets of the text's opening and closing braces; `last` is 0 when the
 * text is not one JSON object. */
typedef struct {
    size_t first, last;
} DocSpan;

static DocSpan doc_span(Strbuf *out, size_t from) {
    size_t open_at = 0;
    size_t close = text_close(out, from, &open_at);
    if (!close) return (DocSpan){0, 0};
    size_t first = open_at + 1, last = close - 1;
    if (last <= first || out->buf[first] != '{' || out->buf[last] != '}') return (DocSpan){0, 0};
    return (DocSpan){first, last};
}

/* `,"notes":["<note>"]` with the given quote spelling; 0 when it does not fit. */
static int notes_member(char *out, size_t cap, const char *note, const char *quote, int comma) {
    int n = snprintf(out, cap, "%s%snotes%s:[%s%s%s]", comma ? "," : "", quote, quote, quote,
                     note, quote);
    /* A negative n casts to a huge size_t, so this also catches errors. */
    return (size_t)n < cap;
}

/* The closing brace of the structuredContent copy, or 0 when there is none. */
static size_t structured_close(const Strbuf *out, size_t from) {
    JsonStr reply = {out->buf + from, out->len - from}, result, doc;
    if (!json_walk_find(reply, "result", &result) ||
        !json_walk_find(result, "structuredContent", &doc) || doc.len < 2)
        return 0;
    return (size_t)(doc.ptr - out->buf) + doc.len - 1;
}

/* Inserted at the head of runs[].invocations[].toolExecutionNotifications. */
#define SARIF_NOTIFICATIONS TEXT_QUOTE "toolExecutionNotifications" TEXT_QUOTE ":["

static int carry_in_sarif(Strbuf *out, DocSpan doc, const char *note) {
    const char *key = strstr(out->buf + doc.first, SARIF_NOTIFICATIONS);
    if (!key) return 0;
    size_t at = (size_t)(key - out->buf) + strlen(SARIF_NOTIFICATIONS);
    if (at >= doc.last) return 0;
    char entry[NOTE_MEMBER_CAP];
    int n = snprintf(entry, sizeof(entry),
                     "{" TEXT_QUOTE "level" TEXT_QUOTE ":" TEXT_QUOTE "warning" TEXT_QUOTE
                     "," TEXT_QUOTE "message" TEXT_QUOTE ":{" TEXT_QUOTE "text" TEXT_QUOTE ":"
                     TEXT_QUOTE "%s" TEXT_QUOTE "}}%s",
                     note, out->buf[at] == ']' ? "" : ",");
    if ((size_t)n >= sizeof(entry)) return 0;
    note_splice(out, at, entry);
    return 1;
}

/* The shortest member value that can hold a document: `"{}"`, its quotes included. */
#define SHORTEST_DOCUMENT "\"{}\""

/* A notes member before the closing brace at `at`; 0 when it does not fit. */
static int notes_at(Strbuf *out, size_t at, const char *note, const char *quote, int comma) {
    char member[NOTE_MEMBER_CAP];
    if (!notes_member(member, sizeof(member), note, quote, comma)) return 0;
    note_splice(out, at, member);
    return 1;
}

/* Both copies of the JSON report, the later first so earlier offsets hold. */
static int carry_in_json(Strbuf *out, size_t from, DocSpan doc, const char *note) {
    char escaped[NOTE_MEMBER_CAP];
    int comma = doc.last - doc.first > 1;
    if (!notes_member(escaped, sizeof(escaped), note, TEXT_QUOTE, comma)) return 0;
    size_t structured = structured_close(out, from);
    /* The raw form is shorter, so it fits whenever the escaped one did. */
    if (structured > doc.last) (void)notes_at(out, structured, note, RAW_QUOTE, comma);
    note_splice(out, doc.last, escaped);
    return 1;
}

McpNoteCarry mcp_text_note_carry(Strbuf *out, size_t from, const char *note, int sarif) {
    if (!note || !*note || from >= out->len) return MCP_NOTE_NOT_A_DOCUMENT;
    DocSpan doc = doc_span(out, from);
    if (!doc.last) return MCP_NOTE_NOT_A_DOCUMENT;
    int placed = sarif ? carry_in_sarif(out, doc, note) : carry_in_json(out, from, doc, note);
    return placed ? MCP_NOTE_CARRIED : MCP_NOTE_DROPPED;
}

McpNoteCarry mcp_text_note_carry_member(Strbuf *out, const char *member, const char *note,
                                        int sarif) {
    if (!note || !*note || out->len == 0) return MCP_NOTE_NOT_A_DOCUMENT;
    sb_cstr(out);
    JsonStr raw;
    if (!json_walk_find((JsonStr){out->buf, out->len}, member, &raw) ||
        raw.len < sizeof(SHORTEST_DOCUMENT) - 1 || raw.ptr[0] != '"')
        return MCP_NOTE_NOT_A_DOCUMENT;
    size_t open_at = (size_t)(raw.ptr - out->buf);
    DocSpan doc = {open_at + 1, open_at + raw.len - 2};
    if (out->buf[doc.first] != '{' || out->buf[doc.last] != '}') return MCP_NOTE_NOT_A_DOCUMENT;
    int placed = sarif ? carry_in_sarif(out, doc, note)
                       : notes_at(out, doc.last, note, TEXT_QUOTE, doc.last - doc.first > 1);
    return placed ? MCP_NOTE_CARRIED : MCP_NOTE_DROPPED;
}

int mcp_text_note_plain(const char *s) {
    for (; *s; s++)
        if (*s == '"' || *s == '\\' || (unsigned char)*s < ' ') return 0;
    return 1;
}
