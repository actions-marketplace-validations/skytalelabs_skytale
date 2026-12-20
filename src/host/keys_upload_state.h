/* Whether the computation keys may be POSTed to /cache now: a state machine
 * with one pure step per outcome, a pure gate, and the on-disk marker codec.
 * The home marker is shared by every process and rules on failures; the run
 * holds a fresh upload and a refusal with no wait. Pure: no I/O, no clock. */
#ifndef SKYTALE_KEYS_UPLOAD_STATE_H
#define SKYTALE_KEYS_UPLOAD_STATE_H

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* An accepted upload is not repeated within this many seconds. */
#define KEYS_UPLOAD_MIN_INTERVAL_S 300

#define KEYS_UPLOAD_QUOTA_SPENT "the key's hourly key-upload allowance is used up"

/* Waits are reported in whole minutes, rounded up. */
#define KEYS_UPLOAD_S_PER_MIN 60

#define KEYS_UPLOAD_STATUS_RATE_LIMITED 429
#define KEYS_UPLOAD_STATUS_SERVER_ERROR_MIN 500
#define KEYS_UPLOAD_STATUS_SERVER_ERROR_END 600

#define KEYS_UPLOAD_DECIMAL 10

/* The longest marker: two 20-digit counts, a 10-digit one and two spaces. */
#define KEYS_UPLOAD_MARKER_CAP 64

typedef enum {
    KEYS_UPLOAD_OPEN = 0,   /* nothing stands in the way of a POST */
    KEYS_UPLOAD_SENT,       /* the server accepted an upload */
    KEYS_UPLOAD_COOLING,    /* uploads failed; the schedule names the wait */
    KEYS_UPLOAD_REFUSED,    /* the key's /cache allowance is spent */
} KeysUploadKind;
#define KEYS_UPLOAD_KIND_COUNT (KEYS_UPLOAD_REFUSED + 1)

typedef struct {
    KeysUploadKind kind;
    union {
        struct { uint64_t at; } sent;
        struct { uint64_t at; uint32_t failures; } cooling;
        /* wait_s 0: the refusal named no wait, and stands for the run. */
        struct { uint64_t at; uint32_t failures; long wait_s; } refused;
    } in;
} KeysUpload;

#define KEYS_UPLOAD_INIT {KEYS_UPLOAD_OPEN, {{0}}}

/* What one POST came back as. */
typedef enum {
    KEYS_UPLOAD_ACCEPTED = 0,   /* a 2xx */
    KEYS_UPLOAD_RATE_REFUSED,   /* a 429 */
    KEYS_UPLOAD_SERVER_FAILED,  /* no reply at all, or a 5xx */
    KEYS_UPLOAD_REJECTED,       /* any other status: waiting does not cure it */
} KeysUploadEventKind;
#define KEYS_UPLOAD_EVENT_COUNT (KEYS_UPLOAD_REJECTED + 1)

typedef struct {
    KeysUploadEventKind kind;
    uint64_t now;
    long retry_after_s;         /* KEYS_UPLOAD_RATE_REFUSED: 0 when none was named */
} KeysUploadEvent;

/* `accepted` is the transport's own verdict on the status. */
static inline KeysUploadEvent keys_upload_event_of(int accepted, long http_code,
                                                   long retry_after_s, uint64_t now) {
    KeysUploadEventKind kind = KEYS_UPLOAD_REJECTED;
    if (accepted) kind = KEYS_UPLOAD_ACCEPTED;
    else if (http_code == KEYS_UPLOAD_STATUS_RATE_LIMITED) kind = KEYS_UPLOAD_RATE_REFUSED;
    else if (http_code == 0 || (http_code >= KEYS_UPLOAD_STATUS_SERVER_ERROR_MIN &&
                                http_code < KEYS_UPLOAD_STATUS_SERVER_ERROR_END))
        kind = KEYS_UPLOAD_SERVER_FAILED;
    return (KeysUploadEvent){kind, now, retry_after_s > 0 ? retry_after_s : 0};
}

/* Consecutive failed uploads behind a state; each one lengthens the wait. */
static inline uint32_t keys_upload_failures(const KeysUpload *s) {
    switch (s->kind) {
    case KEYS_UPLOAD_COOLING: return s->in.cooling.failures;
    case KEYS_UPLOAD_REFUSED: return s->in.refused.failures;
    case KEYS_UPLOAD_OPEN:
    case KEYS_UPLOAD_SENT: break;
    }
    return 0;
}

/* The state after one upload outcome; every pair is legal. */
static inline KeysUpload keys_upload_step(KeysUpload s, KeysUploadEvent e) {
    const uint32_t failures = keys_upload_failures(&s) + 1;
    switch (e.kind) {
    case KEYS_UPLOAD_ACCEPTED:
        return (KeysUpload){KEYS_UPLOAD_SENT, {.sent = {e.now}}};
    case KEYS_UPLOAD_RATE_REFUSED:
        return (KeysUpload){KEYS_UPLOAD_REFUSED,
                            {.refused = {e.now, failures, e.retry_after_s}}};
    case KEYS_UPLOAD_SERVER_FAILED:
        return (KeysUpload){KEYS_UPLOAD_COOLING, {.cooling = {e.now, failures}}};
    case KEYS_UPLOAD_REJECTED: break;
    }
    return s;
}

/* Cooldown after `failures` consecutive failures: 30s, 60s, 2m, 5m, 15m,
 * then a 1h cap. */
static inline long keys_upload_cooldown_s(uint32_t failures) {
    static const long table[] = {30, 60, 120, 300, 900, 3600};
    static const size_t last = (sizeof(table) / sizeof(table[0])) - 1;
    if (failures == 0) return 0;
    const size_t idx = failures - 1;
    return table[idx > last ? last : idx];
}

/* What a caller that wants the keys uploaded does at one `now`. */
typedef enum {
    KEYS_UPLOAD_MAY_SEND = 0,
    KEYS_UPLOAD_VERIFY_ONLY,     /* the server holds what was just sent: probe it */
    KEYS_UPLOAD_WAIT_UNHEALTHY,  /* the schedule's wait after failures */
    KEYS_UPLOAD_WAIT_QUOTA,      /* the allowance is spent */
} KeysUploadGateKind;

typedef struct {
    KeysUploadGateKind kind;
    union {
        struct { uint64_t remaining_s; uint32_t failures; } unhealthy;
        struct { uint64_t resets_in_s; } quota;   /* 0: the server did not say */
    } with;
} KeysUploadGate;

static inline uint64_t keys_upload_left(uint64_t at, long wait_s, uint64_t now) {
    const uint64_t until = at + (uint64_t)wait_s;
    return now < until ? until - now : 0;
}

/* What one holder's state says by itself. */
static inline KeysUploadGate keys_upload_gate_of(const KeysUpload *s, uint64_t now) {
    const KeysUploadGate send = {KEYS_UPLOAD_MAY_SEND, {{0, 0}}};
    uint64_t left;
    switch (s->kind) {
    case KEYS_UPLOAD_SENT:
        if (now - s->in.sent.at >= KEYS_UPLOAD_MIN_INTERVAL_S) return send;
        return (KeysUploadGate){KEYS_UPLOAD_VERIFY_ONLY, {{0, 0}}};
    case KEYS_UPLOAD_COOLING:
        left = keys_upload_left(s->in.cooling.at,
                                keys_upload_cooldown_s(s->in.cooling.failures), now);
        if (left == 0) return send;
        return (KeysUploadGate){KEYS_UPLOAD_WAIT_UNHEALTHY,
                                {.unhealthy = {left, s->in.cooling.failures}}};
    case KEYS_UPLOAD_REFUSED:
        left = keys_upload_left(s->in.refused.at, s->in.refused.wait_s, now);
        if (left == 0 && s->in.refused.wait_s > 0) return send;
        return (KeysUploadGate){KEYS_UPLOAD_WAIT_QUOTA, {.quota = {left}}};
    case KEYS_UPLOAD_OPEN: break;
    }
    return send;
}

/* The home marker answers first. A run's own failures never block, so
 * removing the marker forces a retry. */
static inline KeysUploadGate keys_upload_gate(const KeysUpload *home, const KeysUpload *run,
                                              uint64_t now) {
    const KeysUploadGate shared = keys_upload_gate_of(home, now);
    if (shared.kind != KEYS_UPLOAD_MAY_SEND || run->kind == KEYS_UPLOAD_COOLING) return shared;
    return keys_upload_gate_of(run, now);
}

static inline void keys_upload_quota_text(char *out, size_t cap, uint64_t resets_in_s) {
    if (resets_in_s == 0)
        (void)snprintf(out, cap, KEYS_UPLOAD_QUOTA_SPENT "; retry later");
    else
        (void)snprintf(out, cap, KEYS_UPLOAD_QUOTA_SPENT "; resets in %lu min",
                       (unsigned long)((resets_in_s + KEYS_UPLOAD_S_PER_MIN - 1) /
                                       KEYS_UPLOAD_S_PER_MIN));
}

/* The stored marker, or "" for no marker: two fields "<at> <failures>" is a
 * cooling, three a refusal, whose wait is the schedule's when none was named. */
static inline int keys_upload_encode(const KeysUpload *s, char out[KEYS_UPLOAD_MARKER_CAP]) {
    out[0] = '\0';
    switch (s->kind) {
    case KEYS_UPLOAD_COOLING:
        return snprintf(out, KEYS_UPLOAD_MARKER_CAP, "%" PRIu64 " %u", s->in.cooling.at,
                        s->in.cooling.failures);
    case KEYS_UPLOAD_REFUSED:
        if (s->in.refused.wait_s > 0)
            return snprintf(out, KEYS_UPLOAD_MARKER_CAP, "%" PRIu64 " %u %ld",
                            s->in.refused.at, s->in.refused.failures, s->in.refused.wait_s);
        return snprintf(out, KEYS_UPLOAD_MARKER_CAP, "%" PRIu64 " %u %ld", s->in.refused.at,
                        s->in.refused.failures, keys_upload_cooldown_s(s->in.refused.failures));
    case KEYS_UPLOAD_OPEN:
    case KEYS_UPLOAD_SENT: break;
    }
    return 0;
}

/* One unsigned decimal field at *p, at most `max`; 1 with *p moved past it. */
static inline int keys_upload_field(const char **p, uint64_t max, uint64_t *out) {
    if (**p < '0' || **p > '9') return 0;
    char *end = NULL;
    errno = 0;
    const unsigned long long v = strtoull(*p, &end, KEYS_UPLOAD_DECIMAL);
    if (errno != 0 || v > max) return 0;
    *p = end;
    *out = v;
    return 1;
}

/* 1 with *out set when `text` is exactly one stored state; else 0. */
static inline int keys_upload_decode(const char *text, KeysUpload *out) {
    uint64_t at = 0;
    uint64_t failures = 0;
    uint64_t wait_s = 0;
    const char *p = text;
    if (!keys_upload_field(&p, UINT64_MAX, &at) || *p++ != ' ' ||
        !keys_upload_field(&p, UINT32_MAX, &failures) || failures == 0)
        return 0;
    if (*p == '\0') {
        *out = (KeysUpload){KEYS_UPLOAD_COOLING, {.cooling = {at, (uint32_t)failures}}};
        return 1;
    }
    if (*p++ != ' ' || !keys_upload_field(&p, LONG_MAX, &wait_s) || wait_s == 0 || *p != '\0')
        return 0;
    *out = (KeysUpload){KEYS_UPLOAD_REFUSED,
                        {.refused = {at, (uint32_t)failures, (long)wait_s}}};
    return 1;
}

#endif /* SKYTALE_KEYS_UPLOAD_STATE_H */
