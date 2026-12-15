/* The Skytale host's functions: what skytale_host_net.c lets its neighbours call.
 * The state they act on is the SkytaleHost (skytale_host.h). */
#ifndef SKYTALE_HOST_NET_H
#define SKYTALE_HOST_NET_H

#include <stddef.h>
#include <stdint.h>

#include "client_lifecycle.h"
#include "json_rpc.h"
#include "mcp_response.h"
#include "server_probe.h"
#include "skytale_host.h"

/* Fixes the egress policy and wires the search transport, warmup and search service from the
 * caller-filled h->identity; the planner is not started. 0, or -1 on failure. */
int skytale_host_init(SkytaleHost *h, const EgressPolicyEnv *policy);

/* Start the planner at `path` and send INIT (this host's switches, a fresh
 * handle key). 0 once it is ready, -1 on failure. */
int skytale_host_start_planner(SkytaleHost *h, const char *path);

/* The news index's host inside an MCP session's process, started on the first
 * news call: its own data directory, snapshot, planner process and key upload.
 * It shares the secret key, the install id and the one egress, whose policy
 * admits the news index's name beside the first and keeps each index's
 * snapshot id and keys hash apart. NULL when `h` pins no second index, or the
 * planner cannot start. Its index loads on first use. */
SkytaleHost *skytale_host_news(SkytaleHost *h);

/* Stop the news host's planner and free it; nothing when none was started. */
void skytale_host_news_stop(SkytaleHost *h);

/* Fetch the warmup (the planner receives it through the load hook) and mark
 * the index loaded. Returns warmup_load.h's verdict. */
WarmupLoadStatus skytale_host_load_index(SkytaleHost *h);

/* What a load that ended `st` tells the request loop. `server_failed` is the
 * status of a server that answered with a failure, or 0. */
ClientLoadOutcome skytale_host_load_outcome(WarmupLoadStatus st, long server_failed);

/* Check the loaded snapshot against the published ledger (snapshot_ledger.h),
 * once per session. UNCHECKED with no snapshot and under --offline. */
SnapshotLedgerVerdict skytale_host_check_ledger(SkytaleHost *h);

/* --offline's text in place of the missing-index remedy: the index lives on
 * the service, so no local repair can help. */
#define SKYTALE_OFFLINE_INDEX_TEXT \
    "Error: --offline sends no request, and Skytale reads the index from its " \
    "service; there is no offline vulnerability database. Re-run without --offline."

/* What a request gets when the planner is down and will not start again. */
#define SKYTALE_PLANNER_DOWN_TEXT \
    "Error: the planner is not running and could not be restarted. Start Skytale again."

/* The index loaded into a running planner, by the repairs client_lifecycle.h
 * names. 0, or -1 with the user-facing reason in h->index_error. */
int skytale_host_require_index(SkytaleHost *h);

/* One request to the planner (client_request.h): a down planner is started first,
 * and one cut short by a snapshot change runs once more. 0, or -1 with reply->err. */
int skytale_host_call(SkytaleHost *h, const PlannerCallRequest *req, const PlannerCallReply *reply);


/* The planner beside `exe_dir`, else in lib/ beside it; with neither present,
 * the beside-it path, so the start failure names it. */
void skytale_host_planner_path(const char *exe_dir, char *out, size_t out_len);

/* The key lifecycle bound to this host (verify step included). */
KeysLifecycle skytale_host_keys(SkytaleHost *h);

/* This build's release string, X-Client-Version's value. */
const char *skytale_host_version(void);

long skytale_host_now_ms(void *ctx);

/* What an authed GET of the server's /up answers: the server, the key, or
 * neither (server_probe.h). */
ServerProbe skytale_host_probe_up(void *ctx);

/* The selector the planner built for the key check, or NULL before the
 * warmup loaded. */
const int64_t *skytale_host_check_selector(const SkytaleHost *h);

/* The router's host-tool binding: get_usage and feedback, answered over
 * this host's transport. */
int skytale_host_tool_claims(JsonStr name);
void skytale_host_tool(void *ctx, JsonRpcReq *req, Strbuf *out);

#endif /* SKYTALE_HOST_NET_H */
