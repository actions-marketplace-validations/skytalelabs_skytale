#include "skytale_host_modes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "device_id.h"
#include "keys_hash_cache.h"
#include "machine_id.h"
#include "mcp_response.h"
#include "mcp_text_note.h"
#include "snapshot_ledger.h"
#include "skytale_host_net.h"
#include "warmup_cache.h"
#include "warmup_fetch.h"

int skytale_run_setup(const char *user) {
    char device_id[DEVICE_ID_HEX_LEN + 1];
    device_id_compute(device_id, machine_id_read, user);
    printf("%s\n", device_id);
    return 0;
}

int skytale_run_repair(const char *data_dir) {
    (void)fprintf(stderr, "Clearing the cached index...\n");
    warmup_cache_repair_dir(data_dir);
    (void)fprintf(stderr, "Cache cleared. The index downloads again when Skytale next starts.\n");
    return 0;
}

/* keys_lifecycle_ensure, with its failure reason on stderr after `prefix`. */
static int ensure_keys_or_report(SkytaleHost *h, const char *prefix) {
    char msg[256] = {0};
    if (keys_lifecycle_ensure(skytale_host_keys(h), msg, sizeof(msg)) == 0) return 0;
    (void)fprintf(h->err, "%s%s\n", prefix, msg);
    return -1;
}

/* Removing the private key and the keys-hash cache makes ensure regenerate
 * and re-upload the computation keys from a clean slate. */
int skytale_run_refresh_keys(SkytaleHost *h) {
    char path[600];
    (void)snprintf(path, sizeof(path), "%s/private_ctx.bin", h->identity.key_dir);
    unlink(path);
    KeysHashCache cache;
    keys_hash_cache_init(&cache, h->identity.data_dir);
    keys_hash_cache_clear(&cache);
    if (ensure_keys_or_report(h, "skytale: refresh-keys failed: ") != 0)
        return 1;
    (void)fprintf(h->err, "Computation keys regenerated and uploaded.\n");
    return 0;
}

int skytale_run_verify(SkytaleHost *h) {
    if (ensure_keys_or_report(h, "verify failed: ") != 0) return 1;
    if (keys_lifecycle_send(skytale_host_keys(h)) != 0) {
        (void)fprintf(h->err, "verify failed: %s\n",
                h->last_error[0] ? h->last_error : "key upload failed");
        return 1;
    }
    (void)fprintf(h->out, "verify ok\n");
    return 0;
}

int skytale_run_compat(SkytaleHost *h) {
    const VersionCompatCheck *c = &h->warmup.compat;
    if (!c->checked)
        (void)fprintf(h->out, "unknown: /snapshot unreachable\n");
    else
        (void)fprintf(h->out, "%s: %s\n", c->verdict.code == COMPAT_OK ? "compatible" : "incompatible",
                c->verdict.detail);
    warmup_fetch_print_last_update_event(h->identity.key_dir, h->out);
    return c->checked && c->verdict.code == COMPAT_OK ? 0 : 1;
}

static int read_all(const char *path, Strbuf *sb) {
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "rb");
    if (!f) return 0;
    char chunk[8192];
    size_t got;
    while ((got = fread(chunk, 1, sizeof(chunk), f)) > 0) sb_add(sb, chunk, got);
    int ok = !ferror(f);
    if (f != stdin) (void)fclose(f);
    return ok;
}

/* A short text is buffered whole, so a write that fails fails at the
 * close: that is the status read. */
static void put_file(const char *path, const char *mode, const char *text, FILE *err) {
    FILE *f = fopen(path, mode);
    if (f) (void)fputs(text, f);
    if (!f || fclose(f) != 0) (void)fprintf(err, "cannot write %s\n", path);
}

/* A `--ci` answer into the runner's files: summary and outputs appended, the
 * findings note replaced, or removed when the run found nothing. */
static void write_ci_files(const SkytaleCli *cli, JsonStr doc, FILE *err) {
    const struct { const char *path, *member; int replace; } files[] = {
        {cli->summary_file, "summary", 0},
        {cli->outputs_file, "outputs", 0},
        {cli->findings_file, "note", 1},
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        char *text = NULL;
        if (!files[i].path || !skytale_cli_answer_text(doc, files[i].member, &text)) continue;
        if (!files[i].replace) put_file(files[i].path, "a", text, err);
        else if (text[0]) put_file(files[i].path, "w", text, err);
        else (void)remove(files[i].path);
        free(text);
    }
}

/* A digest's memory of the stories told, replaced whole. */
static void write_seen(const SkytaleCli *cli, JsonStr doc, FILE *err) {
    char *text = NULL;
    if (!cli->seen || !skytale_cli_answer_text(doc, "seen", &text)) return;
    put_file(cli->seen, "w", text, err);
    free(text);
}

/* The allowance note (usage_notice.h) inside a document report, so a JSON or SARIF
 * consumer reads a refusal; one with no place for it goes on stderr instead. */
static void note_the_report(SkytaleHost *h, const SkytaleCli *cli, Strbuf *answer) {
    if (!cli || !(cli->json || cli->sarif)) return;
    skytale_host_usage_note(h);
    if (!h->usage_note[0]) return;
    const char *note = h->usage_note;
    if (!mcp_text_note_plain(note) ||
        mcp_text_note_carry_member(answer, "report", note, cli->sarif) != MCP_NOTE_CARRIED)
        (void)fprintf(h->err, "%s\n", note);
}

/* One command-line method through the planner: its report on stdout and its status,
 * else SKYTALE_EXIT_INCOMPLETE. `cli` is a search's command line, else NULL. */
static int run_cli_method(SkytaleHost *h, const Strbuf *req, const char *what,
                          const SkytaleCli *cli) {
    Strbuf resp, text;
    sb_init(&resp); sb_init(&text);
    char err[256];
    int rc = SKYTALE_EXIT_INCOMPLETE;
    const PlannerCallRequest call = {req->buf, req->len,
                                     (uint8_t)auto_update_pending(&h->auto_update)};
    const PlannerCallReply reply = {&resp, err, sizeof(err)};
    if (skytale_host_call(h, &call, &reply) != 0) {
        (void)fprintf(h->err, "%s failed: %s\n", what, err);
        note_the_report(h, cli, &text);
        goto done;
    }
    sb_cstr(&resp);
    /* The note is taken even from an answer that is no report, so a refusal
     * the searches were given still says why. */
    int answered = mcp_result_text(&resp, &text);
    note_the_report(h, cli, &text);
    int code = -1;
    if (answered) code = skytale_cli_print_answer(h->out, h->err, (JsonStr){text.buf, text.len});
    if (code < 0) {
        (void)fprintf(h->err, "%s failed: %s\n", what, resp.buf);
        goto done;
    }
    rc = code;
    if (cli && cli->ci) write_ci_files(cli, (JsonStr){text.buf, text.len}, h->err);
    if (cli) write_seen(cli, (JsonStr){text.buf, text.len}, h->err);
done:
    sb_free(&resp); sb_free(&text);
    return rc;
}

int skytale_run_check_search(SkytaleHost *h, int rounds) {
    if (ensure_keys_or_report(h, "") != 0) return 1;
    if (!skytale_host_check_selector(h)) {
        (void)fprintf(h->err, "check-search: the index is not loaded\n");
        return 1;
    }
    char line[128];
    (void)snprintf(line, sizeof(line), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":"
                   "\"planner/check_search\",\"params\":{\"rounds\":%d}}", rounds);
    Strbuf req;
    sb_init(&req);
    sb_adds(&req, line);
    int rc = run_cli_method(h, &req, "check-search", NULL);
    sb_free(&req);
    return rc;
}

/* A report whose stdout is read whole by a program: notes go to stderr. */
static int is_document(const SkytaleCli *cli) {
    return cli->digest || cli->json || cli->sarif;
}

/* The ledger sentence the MCP answers carry, so a report never reads as independently
 * corroborated. --json and --sarif reports take it on stderr to stay parseable. */
static void print_ledger_note(SkytaleHost *h, const SkytaleCli *cli) {
    const char *note = snapshot_ledger_note(h->ledger);
    if (note) (void)fprintf(is_document(cli) ? h->err : h->out, "%s\n", note);
}

void skytale_host_usage_note(SkytaleHost *h) {
    const UsageNotice *u = search_service_usage(h->searches);
    char refusal[USAGE_NOTICE_CAP];
    h->usage_refused = usage_notice_refusal(u, refusal, sizeof(refusal));
    (void)usage_notice_sentence(u, h->usage_note, sizeof(h->usage_note));
    search_service_usage_reset(h->searches);
}

/* The allowance note after a text report, where the ledger note goes: a document
 * answer took it already (note_the_report), and a refusal is the report's own line. */
static void print_usage_note(SkytaleHost *h, const SkytaleCli *cli) {
    if (is_document(cli)) return;
    skytale_host_usage_note(h);
    if (!h->usage_note[0] || h->usage_refused) return;
    (void)fprintf(h->out, "%s\n", h->usage_note);
}

/* One search and its status; a file that cannot be read is not checked. */
static int search_once(SkytaleHost *h, const SkytaleCli *cli) {
    Strbuf req;
    sb_init(&req);
    const char *bad = NULL;
    int rc = SKYTALE_EXIT_INCOMPLETE;
    if (!skytale_cli_query_request(&req, cli, read_all, &bad)) {
        (void)fprintf(h->err, "cannot read %s\n", bad);
    } else {
        rc = run_cli_method(h, &req, "audit", cli);
    }
    sb_free(&req);
    return rc;
}

typedef struct {
    SkytaleHost *h;
    const SkytaleCli *cli;
    int rc;
} ListedSearch;

/* One listed file as `search <file>`, its report under a line naming it. */
static void search_listed(const char *path, void *ctx) {
    ListedSearch *run = ctx;
    SkytaleCli one = *run->cli;
    one.files_from = NULL;
    one.file = path;
    (void)fprintf(run->h->out, "== %s\n", path);
    run->rc = skytale_cli_worst_exit(run->rc, search_once(run->h, &one));
}

/* Every file of a --files-from list in this one process: each launch spends
 * a /snapshot request, so a sweep of one launch per file meets that budget. */
static int search_list(SkytaleHost *h, const SkytaleCli *cli) {
    Strbuf list;
    sb_init(&list);
    ListedSearch run = {h, cli, 0};
    if (!read_all(cli->files_from, &list)) {
        (void)fprintf(h->err, "cannot read %s\n", cli->files_from);
        run.rc = SKYTALE_EXIT_INCOMPLETE;
    } else if (!skytale_cli_each_listed(&list, search_listed, &run)) {
        (void)fprintf(h->err, "%s names no file\n", cli->files_from);
        run.rc = SKYTALE_EXIT_INCOMPLETE;
    }
    sb_free(&list);
    return run.rc;
}

int skytale_run_audit(SkytaleHost *h, const SkytaleCli *cli) {
    /* The index first, as the MCP tools do: without it every pin can only error. */
    if (skytale_host_require_index(h) != 0) {
        (void)fprintf(h->err, "%s\n", h->index_error);
        return SKYTALE_EXIT_INCOMPLETE;
    }
    /* A digest with no --seen remembers in the data directory, so a re-check is quiet. */
    SkytaleCli kept = *cli;
    char seen[PATH_MAX];
    if (cli->digest && !cli->seen) {
        (void)snprintf(seen, sizeof(seen), "%s/" NEWS_SEEN_FILE, h->identity.data_dir);
        kept.seen = seen;
        cli = &kept;
    }
    int rc = cli->files_from ? search_list(h, cli) : search_once(h, cli);
    print_ledger_note(h, cli);
    print_usage_note(h, cli);
    return rc;
}

int skytale_run_known_answers(SkytaleHost *h) {
    Strbuf req;
    sb_init(&req);
    sb_adds(&req, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"planner/known_answers\","
                  "\"params\":{}}");
    int rc = run_cli_method(h, &req, "known-answers", NULL);
    sb_free(&req);
    return rc;
}
