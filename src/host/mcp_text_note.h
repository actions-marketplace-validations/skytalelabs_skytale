/* A sentence the host adds to a reply the sandboxed planner wrote, such as
 * a snapshot with no verified public record. It is spliced into the reply's
 * text, or inside a JSON or SARIF document so the document still parses.
 * Only first-party facts belong here, since replies also carry third-party text. */
#ifndef SKYTALE_MCP_TEXT_NOTE_H
#define SKYTALE_MCP_TEXT_NOTE_H

#include <stddef.h>

#include "strbuf.h"

/* Append the JSON-escaped `escaped_note` to the text content of the
 * response in out[from .. out->len). 0 when the region is not a text result. */
int mcp_text_note_append(Strbuf *out, size_t from, const char *escaped_note);

/* What mcp_text_note_carry did. Only after NOT_A_DOCUMENT may the note be
 * appended; a document with no place for it drops it to stay parseable. */
typedef enum {
    MCP_NOTE_NOT_A_DOCUMENT = 0,
    MCP_NOTE_CARRIED = 1,
    MCP_NOTE_DROPPED = -1,
} McpNoteCarry;

/* Carry `note` inside the reply's document: a "notes" array in the JSON
 * report (both copies), or a toolExecutionNotifications entry when `sarif`.
 * `note` must need no JSON escaping. */
McpNoteCarry mcp_text_note_carry(Strbuf *out, size_t from, const char *note, int sarif);

/* The same for the document inside the JSON string member `member` of `out`,
 * which is how the command line is answered with its report (skytale_cli.h). */
McpNoteCarry mcp_text_note_carry_member(Strbuf *out, const char *member, const char *note,
                                        int sarif);

/* 1 when `s` can be spliced into a JSON string unescaped; the usage sentence
 * may carry the server's refusal verbatim. */
int mcp_text_note_plain(const char *s);

#endif /* SKYTALE_MCP_TEXT_NOTE_H */
