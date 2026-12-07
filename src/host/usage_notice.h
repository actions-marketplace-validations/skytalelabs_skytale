/* The only words this client says about the account's spend: a note after an
 * answer once the credit is nearly gone, and the refusal that replaces an
 * answer once it is. Both come only from what the server sent: the X-Skytale
 * spend headers and a usage_limit_reached 429 body. Whoever made the request
 * records into a caller-owned UsageNotice; the renderers read it. */
#ifndef SKYTALE_USAGE_NOTICE_H
#define SKYTALE_USAGE_NOTICE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "usage_headers.h"   /* what egress read off a reply */

/* The percent of a credit spent at which it starts being worth mentioning. */
#define USAGE_NOTICE_WARN_PCT 80

/* The status a spent allowance is refused with; that reply's body is kept
 * rather than the caller's own failure line. */
#define USAGE_NOTICE_REFUSAL_STATUS 429

/* The error code a spent-allowance 429 names. */
#define USAGE_NOTICE_SPENT_CODE "usage_limit_reached"

/* 1 when `body` names that code; a burst refusal shares the status and names none. */
static inline int usage_notice_is_spent(const uint8_t *body, size_t len) {
    const size_t n = sizeof(USAGE_NOTICE_SPENT_CODE) - 1;
    if (!body) return 0;
    for (size_t i = 0; i + n <= len; i++)
        if (memcmp(body + i, USAGE_NOTICE_SPENT_CODE, n) == 0) return 1;
    return 0;
}

/* The longest either message runs to, a refusal's upgrade link included,
 * and the room kept for the refusal body itself. */
#define USAGE_NOTICE_CAP 512

typedef struct {
    UsageHeaders seen;            /* the last reply that carried them */
    char body[USAGE_NOTICE_CAP];  /* a refused reply's body, verbatim */
    size_t body_len;              /* 0 when no reply was refused */
} UsageNotice;

/* Forget both, so a note never rides on an answer from an earlier call. */
static inline void usage_notice_reset(UsageNotice *u) {
    memset(u, 0, sizeof(*u));
}

/* Record what one reply carried; one with no spend headers leaves the last values. */
static inline void usage_notice_observe(UsageNotice *u, const UsageHeaders *h) {
    if (h->seen) u->seen = *h;
}

/* Keep a refused reply's body for the renderer, since the transfer frees it.
 * A body too long to be the server's refusal is not kept. */
static inline void usage_notice_keep(UsageNotice *u, const uint8_t *body, size_t len) {
    if (!body || len == 0 || len > sizeof(u->body)) return;
    memcpy(u->body, body, len);
    u->body_len = len;
}

/* The kept body's refusal into `out`: 1 for a usage_limit_reached with the
 * server's message, else 0 (the generic failure line then describes the reply). */
int usage_notice_refusal(const UsageNotice *u, char *out, size_t cap);

/* The note for a credit that is nearly spent, or 0 with an empty
 * `out` when the reply named no credit or less than USAGE_NOTICE_WARN_PCT
 * of it is gone. Returns its length. */
size_t usage_notice_text(const UsageNotice *u, char *out, size_t cap);

/* The one sentence a report carries about the allowance: the lead and the
 * server's refusal when a reply was refused, else the nearly-spent note,
 * else an empty `out`. Returns its length; SENTENCE_CAP holds any of them. */
#define USAGE_NOTICE_LIMIT_LEAD "Usage limit reached. "
#define USAGE_NOTICE_SENTENCE_CAP (USAGE_NOTICE_CAP + sizeof(USAGE_NOTICE_LIMIT_LEAD))
size_t usage_notice_sentence(const UsageNotice *u, char *out, size_t cap);

#endif /* SKYTALE_USAGE_NOTICE_H */
