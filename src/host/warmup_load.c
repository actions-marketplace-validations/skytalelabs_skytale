#include "warmup_load.h"

#include <stdio.h>

#include "compat_check.h"
#include "snapshot_rate_limit.h"
#include "snapshot_state.h"
#include "usage_notice.h"
#include "version_compat_check.h"
#include "warmup_part.h"

/* One progress line; a WarmupFetch with no sink loads silently. */
static void note(const WarmupLoad *wl, const char *line) {
    if (wl->fetch->err) (void)fputs(line, wl->fetch->err);
}

/* A blob already on disk skips the GET; whether it is the RIGHT blob is the
 * load's verdict. */
static int complete_on_disk(const char *path) {
    return warmup_part_size(path) > 0;
}

/* The narration's name for the index. */
static const char *index_name(const WarmupLoad *wl) {
    (void)wl;
    return "index";
}

void warmup_load_init(WarmupLoad *wl, WarmupFetch *fetch, const TimingClock *timing) {
    wl->fetch = fetch;
    wl->timing = timing;
}

/* One verdict line, newline-terminated. */
static void note_line(const WarmupLoad *wl, const char *line) {
    note(wl, line);
    note(wl, "\n");
}

/* A refused key: the install is sound, so the line names where a key is set and
 * where to claim one. The key is read at startup, hence the restart. */
static void key_refused_text(const WarmupLoad *wl, char *out, size_t out_len) {
    (void)snprintf(out, out_len,
                   "Error: the server refused this API key. Set SKYTALE_API_KEY, or the "
                   "api_key line in %s, then start %s again. Claim a key at "
                   "https://skytalelabs.com.",
                   client_config_path(wl->fetch->product),
                   client_product_name(wl->fetch->product));
}

/* A spent request budget: the one line for both the narration and the verdict,
 * so a sweep that meets the limit reads the same reason either way. */
static void rate_limited_text(const WarmupLoad *wl, char *out, size_t out_len) {
    snapshot_rate_limit_text(wl->fetch->retry_after_s, index_name(wl),
                             client_product_name(wl->fetch->product), out, out_len);
}

/* Why the handshake failed, for the reader: a spent allowance, a spent request
 * budget and a refused key are the server's own refusals, and are named as such. */
static WarmupLoadStatus no_snapshot(const WarmupLoad *wl) {
    char line[WARMUP_LOAD_TEXT_CAP];
    if (usage_notice_refusal(&wl->fetch->usage, line, sizeof(line))) {
        note_line(wl, line);
        return WARMUP_LOAD_USAGE_REFUSED;
    }
    if (wl->fetch->rate_limited) {
        rate_limited_text(wl, line, sizeof(line));
        note_line(wl, line);
        return WARMUP_LOAD_RATE_LIMITED;
    }
    if (wl->fetch->key_refused) {
        key_refused_text(wl, line, sizeof(line));
        note_line(wl, line);
        return WARMUP_LOAD_KEY_REFUSED;
    }
    /* The reason the retries ran out on, so a load that errors every pin
     * of an audit says which failure it was. */
    (void)snprintf(line, sizeof(line), "warning: /snapshot unreachable; %s not loaded (%s)\n",
                   index_name(wl), snapshot_handshake_reason(wl->fetch->last_error));
    note(wl, line);
    return WARMUP_LOAD_NO_SNAPSHOT;
}

/* /snapshot names the warmup file and carries its AES key and the compat tuple,
 * so one GET decides whether there is an index and whether this binary can read it. */
static WarmupLoadStatus handshake(const WarmupLoad *wl) {
    WarmupFetch *w = wl->fetch;
    if (warmup_fetch_snapshot(w) != 0) return no_snapshot(wl);
    if (!version_compat_check_refused(&w->compat)) return WARMUP_LOAD_OK;
    /* Refuse before the transfer, so an incompatible client downloads nothing. */
    char line[WARMUP_LOAD_TEXT_CAP];
    (void)snprintf(line, sizeof(line), "%s: incompatible with this server: %s\n",
                   client_product_name(w->product), w->compat.verdict.detail);
    note(wl, line);
    return WARMUP_LOAD_INCOMPATIBLE;
}

/* The load sequence every entry shares: the warmup's path (warmup_<short>.bin,
 * so only a new warmup misses the cache), the download when no complete copy exists,
 * the decrypt, and the re-prune. */
static WarmupLoadStatus acquire(const WarmupLoad *wl) {
    WarmupFetch *w = wl->fetch;
    char warmup_path[1100];
    snapshot_state_warmup_path(w->snapshot, w->data_dir, warmup_path, sizeof(warmup_path));

    if (!complete_on_disk(warmup_path) && warmup_fetch_download(w, warmup_path) < 0) {
        /* Nothing usable landed; the load would only repeat the failing GET. */
        note(wl, "warning: warmup download failed\n");
        return WARMUP_LOAD_FAILED;
    }

    timing_clock_mark(wl->timing, "warmup load start");
    int loaded = warmup_fetch_load(w, warmup_path);
    timing_clock_mark(wl->timing, "warmup loaded");
    if (loaded < 0) return WARMUP_LOAD_FAILED;

    /* A decrypt failure re-fetches /snapshot: re-prune files a rotation stranded. */
    warmup_fetch_cleanup_caches(w);
    return WARMUP_LOAD_OK;
}

WarmupLoadStatus warmup_load_from_server(const WarmupLoad *wl) {
    WarmupLoadStatus st = handshake(wl);
    if (st != WARMUP_LOAD_OK) return st;
    /* Before the new path is touched: drop files of superseded snapshots, so disk use stays bounded. */
    warmup_fetch_cleanup_caches(wl->fetch);
    st = acquire(wl);
    if (st == WARMUP_LOAD_OK) return st;
    note(wl, "warning: index failed to load\n");
    return st;
}

void warmup_load_unavailable_text(const WarmupLoad *wl, char *out, size_t out_len) {
    if (usage_notice_refusal(&wl->fetch->usage, out, out_len)) return;
    if (wl->fetch->key_refused) {
        key_refused_text(wl, out, out_len);
        return;
    }
    /* A limit no repair shortens: the wait is the remedy. */
    if (wl->fetch->rate_limited) {
        rate_limited_text(wl, out, out_len);
        return;
    }
    /* A server-side failure leaves the install sound, so the text says to retry. */
    if (wl->fetch->server_failed) {
        (void)snprintf(out, out_len,
                       "Error: %s not loaded: the server is temporarily unavailable "
                       "(HTTP %ld). Try again in a minute.",
                       index_name(wl), wl->fetch->server_failed);
        return;
    }
    const VersionCompatCheck *c = &wl->fetch->compat;
    if (c->checked && c->verdict.code != COMPAT_OK)
        (void)snprintf(out, out_len, "Error: %s not loaded. %s", index_name(wl),
                       c->verdict.detail);
    else
        (void)snprintf(out, out_len, "Error: %s not loaded. Try: %s --repair", index_name(wl),
                       client_product_name(wl->fetch->product));
}
