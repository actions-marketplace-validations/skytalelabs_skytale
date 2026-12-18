/* The host: the MCP stdio server and the command-line modes. Every key, file
 * and connection is in this process; the dataset-specific logic runs in the
 * sandboxed planner (skytale_host.h). */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "auto_update.h"
#include "client_config.h"
#include "client_paths.h"
#include "client_process_env.h"
#include "device_id.h"
#include "dump_guard.h"
#include "egress_policy_env.h"
#include "install_uuid.h"
#include "keys_hash_cache.h"
#include "news_host_tool.h"
#include "release_signature.h"
#include "self_update.h"
#include "snapshot_pubkey.h"
#include "skytale_host_main.h"
#include "uninstall.h"

#include "client_product.h"
#include "skytale_host_modes.h"
#include "skytale_host_plan.h"
#include "skytale_host_net.h"
#include "skytale_mcp_router.h"

#define PRODUCT CLIENT_PRODUCT_SKYTALE
/* The updater and the releases allowlist accept only SKYTALE_PRODUCT's
 * release, so a host built without it would refuse its own update check. */
_Static_assert(SKYTALE_PRODUCT == PRODUCT, "build with -DSKYTALE_PRODUCT=CLIENT_PRODUCT_SKYTALE");

/* The one server Skytale talks to: the build's API origin. No flag,
 * config line or variable changes it. */
#define SKYTALE_HOST_SERVER_URL SKYTALE_API_ORIGIN

/* Config and data dir into the process identity, with SKYTALE_HOST_SERVER_URL. */
static void load_settings(const char *home, const char *env_api_key, ClientConfig *cfg,
                          SkytaleHost *h, int signing_up) {
    char data_dir[sizeof h->identity.data_dir];
    (void)snprintf(data_dir, sizeof(data_dir), "%s/data", home);
    client_config_load(home, cfg);
    client_identity_set_paths(&h->identity, data_dir, SKYTALE_HOST_SERVER_URL,
                              client_config_api_key(cfg, env_api_key));
    if (!h->identity.api_key[0] && !signing_up)
        (void)fprintf(stderr, "skytale: warning: no API key in SKYTALE_API_KEY or %s, "
                        "server requests will fail\n", client_config_path(CLIENT_PRODUCT_SKYTALE));
}


/* Which index the run searches. A news run is the news index's alone; an MCP
 * session is the scanner's, and may also name the news index. */
static void choose_index(SkytaleHost *h, const SkytaleCli *cli, SkytaleMode mode) {
    if (skytale_cli_news(cli)) (void)client_identity_use_index(&h->identity, NEWS_HOST_TOOL_INDEX);
    else if (mode == SKYTALE_MODE_MCP) h->second_index = NEWS_HOST_TOOL_INDEX;
}

int skytale_host_published_release(void *ctx, const char *platform, char *out, size_t out_len) {
    const SkytaleUpdateProc *u = ctx;
    char url[600];
    self_update_url(client_product_name(PRODUCT), platform, url, sizeof(url));
    EgressRequest req = {0};
    req.url = url;
    req.timeout_s = 3;
    CurlBuf resp;
    CURLcode res = u->perform(&req, &resp);
    if (res != CURLE_OK || resp.http_code < 200 || resp.http_code >= 300 || !resp.data) {
        curlbuf_free(&resp);
        return -1;
    }
    self_update_release_from_body((const char *)resp.data, resp.len, out, out_len);
    curlbuf_free(&resp);
    return out[0] ? 0 : -1;
}

int skytale_host_search_usable(const SkytaleHost *h) {
    return h->warmup.loaded && !version_compat_check_refused(&h->warmup.compat);
}

/* A client with no loaded index, or one the server refuses, updates in the
 * foreground: a background install would leave it broken meanwhile. */
static void start_auto_update(SkytaleHost *h, const SkytaleUpdateProc *up, AutoUpdateMode update) {
    int usable = skytale_host_search_usable(h);
    AutoUpdateDeps deps = auto_update_process_deps(&up->proc, skytale_host_published_release,
                                                   skytale_host_now_ms);
    (void)auto_update_start(&h->auto_update, up->proc.exe_dir, update, usable, &deps);
}

static int forward_to_planner(void *ctx, const char *line, size_t len, Strbuf *out, char *err,
                              size_t err_cap) {
    SkytaleHost *h = ctx;
    const PlannerCallRequest req = {line, len, (uint8_t)auto_update_pending(&h->auto_update)};
    const PlannerCallReply reply = {out, err, err_cap};
    int rc = skytale_host_call(h, &req, &reply);
    skytale_host_usage_note(h);
    return rc;
}

static int router_ensure_keys(void *ctx, char *err, size_t err_len) {
    return keys_lifecycle_ensure(skytale_host_keys(ctx), err, err_len);
}

static int router_send_keys(void *ctx) {
    return keys_lifecycle_send(skytale_host_keys(ctx));
}

static const char *router_index_error(void *ctx) {
    SkytaleHost *h = ctx;
    return skytale_host_require_index(h) == 0 ? NULL : h->index_error;
}

/* Bound per line: key state, the update flag and the served snapshot change mid-session. */
static SkytaleRouter bind_router(SkytaleHost *h) {
    char pk_path[600];
    (void)snprintf(pk_path, sizeof(pk_path), "%s/private_ctx.bin", h->identity.key_dir);
    struct stat st;
    KeysHashCache cache;
    keys_hash_cache_init(&cache, h->identity.data_dir);
    SnapshotProvenance source;
    (void)snapshot_state_provenance_copy(&h->snapshot, &source);
    return (SkytaleRouter){
        .data_source = source,
        .ledger = h->ledger,
        .usage_note = h->usage_note,
        .has_private_key = stat(pk_path, &st) == 0,
        .keys_hash_cached = h->identity.keys_hash[0] != '\0',
        .keys_uploaded = keys_hash_cache_exists(&cache),
        .update_pending = auto_update_pending(&h->auto_update), .session_open = &h->session_open,
        .version = skytale_host_version(),
        .host_tools = h->host_tools, .last_error = h->last_error,
        .probe_up = skytale_host_probe_up, .now_ms = skytale_host_now_ms,
        .ensure_keys = router_ensure_keys, .send_keys = router_send_keys,
        .host_claims = skytale_host_tool_claims, .host_tool = skytale_host_tool,
        .index_error = router_index_error,
        .forward = forward_to_planner, .ctx = h};
}

static int run_mcp(SkytaleHost *h) {
    (void)setvbuf(stdin, NULL, _IONBF, 0);
    (void)fprintf(h->err, "skytale: MCP server ready\n");
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) > 0) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) n--;
        if (n == 0) continue;
        SkytaleRouter r = bind_router(h);
        Strbuf out;
        sb_init(&out);
        skytale_router_handle_line(&r, line, (size_t)n, &out);
        if (out.len) {
            (void)fwrite(out.buf, 1, out.len, h->out);
            (void)fflush(h->out);
        }
        sb_free(&out);
        auto_update_tick(&h->auto_update);
    }
    free(line);
    return 0;
}

/* The modes whose run ends at the index (skytale_host_plan.h). */
int skytale_host_run_mode(SkytaleHost *h, const SkytaleCli *cli, SkytaleMode mode) {
    switch (mode) {
    case SKYTALE_MODE_COMPAT: return skytale_run_compat(h);
    case SKYTALE_MODE_VERIFY: return skytale_run_verify(h);
    case SKYTALE_MODE_CHECK_SEARCH: return skytale_run_check_search(h, cli->check_search);
    case SKYTALE_MODE_AUDIT: return skytale_run_audit(h, cli);
    case SKYTALE_MODE_KNOWN_ANSWERS: return skytale_run_known_answers(h);
    case SKYTALE_MODE_MCP: return run_mcp(h);
    default:
        (void)fprintf(h->err, "%s: unknown mode\n", client_product_name(PRODUCT));
        return 1;
    }
}

/* SKYTALE_STAGE_PLANNER. */
static int start_planner(SkytaleHost *h, const char *exe_dir) {
    char planner[1200], canonical[PATH_MAX];
    skytale_host_planner_path(exe_dir, planner, sizeof(planner));
    /* The sandbox profile names the planner by its real path: through a
     * symlinked directory (macOS /var, /tmp) it would refuse to run it. */
    if (realpath(planner, canonical)) (void)snprintf(planner, sizeof(planner), "%s", canonical);
    if (skytale_host_start_planner(h, planner) != 0) {
        (void)fprintf(h->err, "skytale: cannot start the planner at %s\n", planner);
        return 1;
    }
    return 0;
}

/* SKYTALE_STAGE_INDEX: the index through to the planner, then the update
 * check. */
static int load_index(SkytaleHost *h, const SkytaleCli *cli, const SkytaleUpdateProc *up,
                      AutoUpdateMode update) {
    if (!cli->offline) {
        (void)skytale_host_load_index(h);
        /* Checked once, here: a snapshot loaded later in the session is not checked again. */
        h->ledger = skytale_host_check_ledger(h);
    }
    start_auto_update(h, up, cli->offline ? AUTO_UPDATE_MODE_OFF : update);
    return 0;
}

/* The modes whose run ends once the home is known. */
static int run_home_mode(SkytaleHost *h, SkytaleMode mode, const char *home, const ClientProcessEnv *env) {
    /* The resolved home is the one removed, so a SKYTALE_HOME install removes itself. */
    if (mode == SKYTALE_MODE_UNINSTALL)
        return uninstall_from_env(client_product_name(PRODUCT), home, env, h->out);
    return skytale_run_repair(h->identity.key_dir);
}

/* The modes whose run ends once the egress is up: each makes its own
 * request and needs no planner. */
static int run_egress_mode(SkytaleHost *h, const SkytaleCli *cli, SkytaleMode mode) {
    if (mode == SKYTALE_MODE_REFRESH_KEYS) return skytale_run_refresh_keys(h);
    egress_global_init();
    if (mode == SKYTALE_MODE_USAGE) return usage_cli(&h->usage);
    char msg[SIGNUP_MSG_CAP];
    int rc = mode == SKYTALE_MODE_SIGNUP ? signup_request(&h->signup, cli->signup, msg, sizeof(msg))
                                         : signup_redeem(&h->signup, cli->signup_code, msg, sizeof(msg));
    (void)fprintf(rc == 0 ? h->out : h->err, "%s\n", msg);
    return rc == 0 ? 0 : 1;
}


/* The planner stages and the mode at the end of them. */
static int run_planner_mode(SkytaleHost *h, const SkytaleCli *cli, SkytaleMode mode, const SkytaleUpdateProc *up,
                            AutoUpdateMode update) {
    int rc = start_planner(h, up->proc.exe_dir);
    if (rc == 0) rc = load_index(h, cli, up, update);
    if (rc == 0) rc = skytale_host_run_mode(h, cli, mode);
    skytale_host_news_stop(h);
    planner_link_stop(&h->link);
    return rc;
}

/* Every stage after the flags, in skytale_host_plan.h's order, up to the one
 * the mode ends at; then the mode. */
static int run_host(SkytaleHost *h, const SkytaleCli *cli, SkytaleMode mode, const ClientProcessEnv *env,
                    char *argv[], char *envp[]) {
    const char *product = client_product_name(PRODUCT);
    SkytaleStage ends_at = skytale_host_mode_plan(mode)->ends_at;
    char home[512], exe_dir[512] = {0};
    client_resolve_skytale_home(env->skytale_home, env->home, product, home, sizeof(home));
    ClientConfig cfg;
    int signing_up = mode == SKYTALE_MODE_SIGNUP || mode == SKYTALE_MODE_SIGNUP_CODE;
    load_settings(home, env->api_key, &cfg, h, signing_up);
    h->home = home;
    choose_index(h, cli, mode);
    h->offline = cli->offline;
    h->routes = skytale_host_mode_routes(mode);
    h->snapshot_pubkey = SKYTALE_SNAPSHOT_PUBKEY_PEM;
    if (ends_at == SKYTALE_STAGE_HOME) return run_home_mode(h, mode, home, env);
    if (install_uuid_resolve(h->identity.api_key, h->identity.key_dir, h->entropy,
                             h->identity.uuid, sizeof(h->identity.uuid), h->err) != 0)
        return 1;
    uint32_t jitter_seed = 0;
    if (h->entropy((unsigned char *)&jitter_seed, sizeof(jitter_seed)) != 0) return 1;
    const EgressPolicyEnv policy = egress_policy_env_from_process(jitter_seed);
    if (skytale_host_init(h, &policy) != 0) return 1;
    int rc;
    if (ends_at == SKYTALE_STAGE_EGRESS) {
        rc = run_egress_mode(h, cli, mode);
    } else {
        client_resolve_exe_dir(exe_dir, sizeof(exe_dir));
        const SkytaleUpdateProc up = {{product, h->identity.key_dir, exe_dir, argv, envp, h->err},
                                  h->perform};
        AutoUpdateMode update = auto_update_mode(env->no_update, cfg.auto_update);
        rc = run_planner_mode(h, cli, mode, &up, update);
    }
    egress_global_cleanup();
    return rc;
}

int skytale_host_main_run(int argc, char *argv[], char *envp[], SkytalePerform perform,
                      InstallUuidEntropy entropy) {
    SkytaleCli cli;
    skytale_cli_parse(argc, argv, &cli);
    if (skytale_cli_early_exit(&cli, skytale_host_version())) return 0;
    /* The updater's ML-DSA check: no home, no mode, no request -- the update
     * script runs this binary for it while the release is still untrusted. */
    if (cli.verify_release) return release_signature_check_release(cli.verify_release);
    SkytaleMode mode = skytale_cli_mode(&cli);
    const ClientProcessEnv env = client_process_env_from_process();
    /* The one mode that needs no home at all. */
    if (skytale_host_mode_plan(mode)->ends_at == SKYTALE_STAGE_FLAGS)
        return skytale_run_setup(device_id_username(env.user, env.logname));
    char cli_err[128];
    if (skytale_cli_validate(&cli, cli_err, sizeof(cli_err)) != 0) {
        (void)fprintf(stderr, "%s\n", cli_err);
        return 1;
    }
    SkytaleHost *h = calloc(1, sizeof(*h));
    if (!h) return 1;
    /* The original descriptors, before any library init can disturb stdio. */
    h->out = fdopen(dup(STDOUT_FILENO), "w");
    h->err = fdopen(dup(STDERR_FILENO), "w");
    h->perform = perform;
    h->entropy = entropy;
    int rc = run_host(h, &cli, mode, &env, argv, envp);
    (void)fclose(h->out);
    (void)fclose(h->err);
    free(h);
    return rc;
}

/* The hardening runs here, first, in every build, including those that compile main out. */
int skytale_host_main_entry(int argc, char *argv[], char *envp[]) {
    (void)dump_guard_apply();  /* before any key material can exist to dump */
    return skytale_host_main_run(argc, argv, envp, egress_perform, install_uuid_urandom);
}

#ifndef SKYTALE_NO_MAIN
int main(int argc, char *argv[], char *envp[]) {
    return skytale_host_main_entry(argc, argv, envp);
}
#endif
