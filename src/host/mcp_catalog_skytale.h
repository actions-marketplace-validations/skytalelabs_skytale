/* Which tools exist, the tools/list entries of the ones the host answers
 * itself, and the info text. Live facts are passed in; nothing here reads a
 * file or a global. */
#ifndef SKYTALE_MCP_CATALOG_SKYTALE_H
#define SKYTALE_MCP_CATALOG_SKYTALE_H

#include <stddef.h>

#include "json_scan.h"
#include "strbuf.h"

typedef enum {
    MCP_TOOL_GET = 0,
    MCP_TOOL_EXPAND,
    MCP_TOOL_SKYTALE_SEARCH,
    MCP_TOOL_CONNECT,
    MCP_TOOL_INFO,
    MCP_TOOL_HEALTH,
    MCP_SKYTALE_TOOL_COUNT,
} McpToolId;

/* Appends one tool's tools/list entry. */
typedef void (*SkytaleToolDescribe)(Strbuf *out);

typedef struct {
    const char *name;
    McpToolId id;
    SkytaleToolDescribe describe;   /* NULL: the planner describes this tool */
} SkytaleToolRow;

/* The row for this tool name, or NULL. */
const SkytaleToolRow *skytale_catalog_tool_find(JsonStr name);

/* Appends the tools/list entries of connect, info and health, each with a
 * leading comma. */
void skytale_catalog_host_tools(Strbuf *out);

/* What the info text reports about this install. */
typedef struct {
    int has_local_keys;       /* the secret key file exists */
    int keys_uploaded;        /* a keys hash is cached, so the server has the keys */
    const char *version;      /* the installed release */
    int update_pending;       /* an update landed mid-session */
    /* The data behind the served index, from /snapshot; NULL or "" when
     * unpublished, and the text says so. */
    const char *snapshot_id;
    const char *pull_digest;  /* content digest of the advisory pull */
    const char *pulled_at;    /* when that pull fetched its feeds */
    /* Whether the snapshot has a signed record in the public ledger
     * (snapshot_ledger_status); NULL reads as "not checked". */
    const char *ledger_status;
} McpInfoState;

/* Writes the info tool's text into out. Returns its length, or -1 when it
 * does not fit in cap. */
int skytale_catalog_info_text(char *out, size_t cap, const McpInfoState *st);

/* Passages of the info text, defined once, by name. */
extern const char INFO_KEYS_TO_UPLOAD[];
extern const char INFO_UPLOAD_TO_STEPS[];
extern const char INFO_VERSION_TO_STATUS[];

/* `parts` joined in order; -1 when they do not fit, else the length. */
int mcp_info_join(char *out, size_t cap, const char *const *parts, size_t n);

#endif /* SKYTALE_MCP_CATALOG_SKYTALE_H */
