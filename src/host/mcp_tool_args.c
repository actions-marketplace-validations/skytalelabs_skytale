#include "mcp_tool_args.h"

#include <string.h>


void mcp_tool_text(Strbuf *out, JsonRpcId id, const char *text) {
    mcp_text_result(out, id, text, strlen(text));
}

