/* The one warmup-load sequence (/snapshot handshake, download, load, cache
 * re-prune) and its entries. Every entry gates on the compat verdict before
 * pulling the warmup. Inputs arrive in the WarmupFetch and TimingClock. */
#ifndef SKYTALE_WARMUP_LOAD_H
#define SKYTALE_WARMUP_LOAD_H

#include <stddef.h>

#include "timing_clock.h"
#include "warmup_fetch.h"

/* Why a caller has no index. This module reports an unreachable /snapshot and
 * a refused version; the entry reports the generic failure. */
typedef enum {
    WARMUP_LOAD_OK = 0,
    WARMUP_LOAD_NO_SNAPSHOT,    /* /snapshot unreachable or unparsable */
    WARMUP_LOAD_INCOMPATIBLE,   /* the server would refuse this binary */
    WARMUP_LOAD_FAILED,         /* download or decrypt ran out of attempts */
    WARMUP_LOAD_USAGE_REFUSED,  /* the account's allowance is spent */
    WARMUP_LOAD_RATE_LIMITED,   /* this key has made too many /snapshot requests */
    WARMUP_LOAD_KEY_REFUSED,    /* the server refused the API key itself */
} WarmupLoadStatus;

/* Room for the longest line this module writes: a compat verdict, or a refusal with its URL. */
#define WARMUP_LOAD_TEXT_CAP USAGE_NOTICE_CAP

typedef struct {
    WarmupFetch *fetch;         /* the fetch, retry and load ladder and its state */
    const TimingClock *timing;  /* marks around the load; a disabled clock is silent */
} WarmupLoad;

void warmup_load_init(WarmupLoad *wl, WarmupFetch *fetch, const TimingClock *timing);

/* Startup: handshake, refuse early on an incompatible server, sweep superseded
 * caches, then acquire. An unreachable /snapshot loads nothing, so a stale cache is never reused. */
WarmupLoadStatus warmup_load_from_server(const WarmupLoad *wl);

/* The "no index" text: the allowance refusal, the refused-key remedy, the rate
 * limit's wait, the compat failure, else the repair hint. The first three leave a
 * working install, so come first. */
void warmup_load_unavailable_text(const WarmupLoad *wl, char *out, size_t out_len);

#endif /* SKYTALE_WARMUP_LOAD_H */
