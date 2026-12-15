#ifndef NEWS_HOST_TOOL_H
#define NEWS_HOST_TOOL_H

#include <stddef.h>

#include "json_rpc.h"
#include "strbuf.h"

/* The `news` tool: cyber security news about the products and packages a
 * stack names, searched in the news index. */
#define NEWS_HOST_TOOL_INDEX "cyber_news"

/* One request line to the planner and its reply; 0 when the reply arrived. */
typedef int (*NewsHostForward)(void *ctx, const char *line, size_t len, Strbuf *out, char *err,
                               size_t err_cap);

typedef struct {
    NewsHostForward forward;
    void *ctx;
} NewsHostToolDeps;

/* The comma-prefixed tools/list entry for the news tool. */
const char *news_host_tool_list_entry(void);

/* True when `name` is the tool this module handles. */
int news_host_tool_claims(JsonStr name);

/* tools/call news: the stack's names searched, the items found as text. */
void handle_news_host_tool(JsonRpcReq *req, Strbuf *out, const NewsHostToolDeps *deps);

#endif /* NEWS_HOST_TOOL_H */
