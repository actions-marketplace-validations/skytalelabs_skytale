#include "news_host_tool.h"

#include <stdlib.h>
#include <string.h>

#include "json_scan.h"
#include "mcp_response.h"
#include "skytale_cli.h"

/* Room for the reason a forward to the planner failed. */
#define NEWS_FORWARD_ERR_CAP 256

static const char ENTRY[] =
    ",{\"name\":\"news\","
    "\"title\":\"Cyber security news for a stack\","
    "\"description\":\"Recent cyber security news about the products and packages "
    "a project runs on: exploited flaws, vendor advisories, malicious packages, "
    "breaches and outages, from the last 30 days, in a search the server cannot "
    "read. Pass 'names': the names to ask about, one a line or comma separated "
    "(for example \\\"nginx, openssl, requests, tailscale\\\"). Use the names a "
    "headline would use: a product (chrome, exchange), a package (requests, "
    "log4j) or a CVE id (CVE-2026-1234), not a version, a file path or a "
    "sentence. Each name is its own encrypted search, so no name leaves this "
    "machine in the clear. "
    "Returns text: a count line, then one entry per story, newest and "
    "most-matched first, with its date, source, headline, which of your names "
    "it matched, the other sources that reported it, and its opening lines. "
    "Read it as news, not as a verdict: an entry says the name was reported "
    "on, not that the version in use is affected. "
    "Cost: a specific name costs a few searches; a broad one (linux, windows, "
    "microsoft) matches far more stories and costs tens. Ask for the names "
    "that matter, and prefer the specific one (openssh, not linux). "
    "No entries for a name means nothing was reported on it in the window.\","
    "\"annotations\":{\"title\":\"Cyber security news for a stack\",\"readOnlyHint\":true,"
    "\"destructiveHint\":false,\"idempotentHint\":true,\"openWorldHint\":true},"
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"names\":{\"type\":\"string\","
    "\"description\":\"Product, package or CVE names, one a line or comma separated.\"}},"
    "\"required\":[\"names\"]}}";

const char *news_host_tool_list_entry(void) {
    return ENTRY;
}

int news_host_tool_claims(JsonStr name) {
    return json_str_eq(name, "news");
}

/* The planner's news report from its reply, or NULL when it carries none. */
static char *report_of(Strbuf *reply) {
    Strbuf doc;
    char *report = NULL;
    sb_init(&doc);
    sb_cstr(reply);   /* mcp_result_text scans to a terminator */
    if (mcp_result_text(reply, &doc))
        (void)skytale_cli_answer_text((JsonStr){sb_cstr(&doc), doc.len}, "report", &report);
    sb_free(&doc);
    return report;
}

void handle_news_host_tool(JsonRpcReq *req, Strbuf *out, const NewsHostToolDeps *deps) {
    if (!req->param_names.len) {
        mcp_error_text_result(out, req->id, "news needs 'names': the names to ask about.");
        return;
    }
    char *stack = json_str_dup(req->param_names);
    Strbuf line, reply;
    char err[NEWS_FORWARD_ERR_CAP] = "";
    sb_init(&line);
    sb_init(&reply);
    sb_adds(&line, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"planner/audit_cli\",\"params\":"
                   "{\"name\":\"search\",\"arguments\":{\"format\":\"text\",\"news\":");
    json_emit_cstr(&line, stack);
    sb_adds(&line, "}}}");
    free(stack);
    char *report = NULL;
    if (deps->forward(deps->ctx, sb_cstr(&line), line.len, &reply, err, sizeof(err)) == 0)
        report = report_of(&reply);
    if (report) mcp_text_result(out, req->id, report, strlen(report));
    else mcp_error_text_result(out, req->id, err[0] ? err : "The news search did not answer.");
    free(report);
    sb_free(&line);
    sb_free(&reply);
}
