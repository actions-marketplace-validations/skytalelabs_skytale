/* The host's state: everything that touches your keys, your files or the network.
 * `skytale` is two executables. The host holds the API key, the computation keys
 * and every connection. The planner runs in a sandbox (planner_sandbox.h) and can
 * only ask the host, over planner_pipe.h, to encrypt and send selectors it names.
 * The planner is `skytale-planner` beside this executable, else in lib/ beside it. */
#ifndef SKYTALE_HOST_H
#define SKYTALE_HOST_H

#include <stddef.h>
#include <stdio.h>

#include "auto_update.h"
#include "backoff_delay.h"
#include "client_identity.h"
#include "egress_policy_env.h"
#include "search_service.h"
#include "signup_tool.h"
#include "search_transport.h"
#include "http_egress.h"
#include "install_uuid.h"
#include "keys_lifecycle.h"
#include "planner_call.h"
#include "planner_link.h"
#include "snapshot_ledger.h"
#include "snapshot_state.h"
#include "timing_clock.h"
#include "usage_tool.h"
#include "warmup_load.h"

#define SKYTALE_PLANNER_NAME "skytale-planner"
#define SKYTALE_HOST_TOOLS_CAP 4096
#define SKYTALE_PLANNER_PATH_CAP 1200
#define SKYTALE_HOST_LAST_ERROR_CAP 512

/* One transfer, egress_perform in the shipped host: the host's own GETs and the key upload. */
typedef CURLcode (*SkytalePerform)(const EgressRequest *req, CurlBuf *resp);

typedef struct SkytaleHost {
    ClientIdentity identity;    /* paths, server url, api key, install uuid, the index named */
    /* The news index, which an MCP session may also search; NULL in every other run. */
    const char *second_index;
    /* That index's own host, started by the first news call: its own snapshot,
     * planner and key upload, in this process and behind the same egress. */
    struct SkytaleHost *news;
    struct SkytaleHost *beside; /* on the news host: the host it was started by */
    char planner_path[SKYTALE_PLANNER_PATH_CAP];  /* the planner started, for the news host's */
    char last_error[SKYTALE_HOST_LAST_ERROR_CAP];  /* the transport leaves its reason here */
    char index_error[WARMUP_LOAD_TEXT_CAP];  /* why a tool got no index, for the user */
    /* The allowance note from the last planner call, "" when none; usage_refused marks a refusal. */
    char usage_note[USAGE_NOTICE_SENTENCE_CAP];
    int usage_refused;
    FILE *out;                  /* the original stdout, before any library init */
    FILE *err;                  /* the original stderr */
    UsageToolDeps usage;        /* the allowance readout over this host's transport */
    SignupDeps signup;          /* the sign-up posts over this host's transport */
    const char *home;           /* the resolved Skytale home: config and pending sign-up */
    char host_tools[SKYTALE_HOST_TOOLS_CAP];  /* the host's own tools/list entries */
    SnapshotState snapshot;
    /* Whether this session's snapshot has a verified public record; decided once, after load. */
    SnapshotLedgerVerdict ledger;
    /* The key that record must verify under: SKYTALE_SNAPSHOT_PUBKEY_PEM, set at composition. */
    const char *snapshot_pubkey;
    SearchTransport search;
    BackoffDelay backoff;
    WarmupFetch warmup;
    long key_refused_at_ms;     /* when the server last refused the API key (client_lifecycle.h) */
    TimingClock timing;
    EgressMulti *multi;         /* the search service's concurrent transfers */
    PlannerLink link;
    SearchService *searches;
    PlannerCaller caller;
    AutoUpdate auto_update;
    int session_open;           /* the MCP client's initialize has been seen (skytale_mcp_router.h) */
    EgressPolicyEnv policy;
    SkytalePerform perform;         /* NULL until skytale_host_init: egress_perform */
    InstallUuidEntropy entropy; /* NULL until skytale_host_init: install_uuid_urandom */
    int offline;                /* --offline: the egress policy refuses every request */
    unsigned routes;            /* the egress routes this run's mode may use (skytale_host_plan.h) */
} SkytaleHost;

#endif /* SKYTALE_HOST_H */
