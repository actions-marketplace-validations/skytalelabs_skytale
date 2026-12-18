/* The header allowlist and the value rule behind each name. */
#include "egress_header_policy.h"
#include "egress_pins.h"
#include "egress_url_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The value rule each header name is held to. */
typedef enum { V_FIXED_CT, V_JSON_CT, V_BEARER, V_KEYS_HASH, V_VERSION,
               V_SNAP_ID, V_RANGE,
               V_INDEX, V_RULE_COUNT } ValRule;

typedef struct { const char *name; ValRule rule; const char *endpoints; } HeaderRule;

/* Each header is valid only on the endpoints listed, space-padded for
 * whole-token match. */
static const HeaderRule HEADER_RULES[] = {
    {"Content-Type",      V_FIXED_CT,  " /hop /cache "},
    /* A sign-up is JSON and carries no key: it is how one is got. */
    {"Content-Type",      V_JSON_CT,   " " EGRESS_SIGNUP_REQUEST_PATH " " EGRESS_SIGNUP_VERIFY_PATH " "},
    {"Authorization",     V_BEARER,    " /hop /cache /snapshot /warmup /up "
                                       "/v1/usage "},
    {"X-Keys-Hash",       V_KEYS_HASH, " /hop "},
    {"X-Client-Version",  V_VERSION,   " /hop /cache "},
    {"X-Snapshot-Id",     V_SNAP_ID,   " /warmup "},
    {"Range",             V_RANGE,     " /warmup "},
    /* Rides wherever Authorization does. */
    {"X-Skytale-Index",   V_INDEX,     " /hop /cache /snapshot /warmup /up "
                                       "/v1/usage "},
    {NULL, 0, NULL},
};

const char *egress_header_rule_name(int i) { return HEADER_RULES[i].name; }

const char *const EGRESS_ALLOWED_HEADERS[] = {
    "Content-Type", "Authorization",
    "X-Keys-Hash", "X-Client-Version",
    "X-Snapshot-Id", "Range", "X-Skytale-Index", NULL,
};

static const char *const CONTENT_TYPES[] = {
    "application/octet-stream", "application/msgpack", NULL,
};
static const char *const JSON_CONTENT_TYPE[] = {"application/json", NULL};

/* A resume offset only: "bytes=<digits>-" with at most 12 digits, capped at
 * the size the server published once known, so the number cannot carry
 * chosen data. */
/* The policy, and the capture of the index the request names. */
typedef struct {
    const EgressPolicy *policy;
    const EgressCapture *capture;
} PinView;

static int range_ok(const PinView *pins, const char *v) {
    if (strncmp(v, "bytes=", 6) != 0) return 0;
    const char *o = v + 6;
    size_t digits = strspn(o, "0123456789");
    if (digits < 1 || digits > 12 || o[digits] != '-' || o[digits + 1] != '\0')
        return 0;
    long long published = pins->capture->warmup_size;
    return published <= 0 || strtoll(o, NULL, 10) <= published;
}

static int in_set(const char *const *set, const char *v) {
    for (int i = 0; set[i]; i++)
        if (strcmp(v, set[i]) == 0) return 1;
    return 0;
}

static const char *pin_bearer(const PinView *p)    { return p->policy->bearer; }
static const char *pin_version(const PinView *p)   { return p->policy->version; }
static const char *pin_keys_hash(const PinView *p) { return p->capture->keys_hash; }
static const char *pin_snap_id(const PinView *p)   { return p->capture->snap_id; }

/* Exactly the pinned index, or the second one when the policy pins one. */
static int index_ok(const PinView *p, const char *v) {
    const EgressPolicy *policy = p->policy;
    return (policy->index[0] && strcmp(v, policy->index) == 0) ||
           (policy->second_index[0] && strcmp(v, policy->second_index) == 0);
}

/* The value must be in an exact-match set, equal a pin egress holds, or fit
 * a shape. Only X-Client-Version may match an empty pin. */
typedef struct {
    const char *const *set;
    const char *(*pin)(const PinView *pins);
    int unpinned_ok;
    int (*shape)(const PinView *pins, const char *v);
} ValueRule;

static const ValueRule VALUE_RULES[] = {
    [V_FIXED_CT]  = {.set = CONTENT_TYPES},
    [V_JSON_CT]   = {.set = JSON_CONTENT_TYPE},
    [V_BEARER]    = {.pin = pin_bearer},
    /* The hash egress computed from the key upload it sent. */
    [V_KEYS_HASH] = {.pin = pin_keys_hash},
    [V_VERSION]   = {.pin = pin_version, .unpinned_ok = 1},
    [V_SNAP_ID]   = {.pin = pin_snap_id},
    [V_RANGE]     = {.shape = range_ok},
    [V_INDEX]     = {.shape = index_ok},
};

_Static_assert(sizeof(VALUE_RULES) / sizeof(VALUE_RULES[0]) == V_RULE_COUNT,
               "every ValRule needs a row, or the table is indexed past "
               "its end");

/* No rule admits free-form text, so a header value cannot carry a query. */
static int value_ok(const PinView *pins, ValRule rule, const char *v) {
    const ValueRule *r = &VALUE_RULES[rule];
    if (r->shape) return r->shape(pins, v);
    if (r->set) return in_set(r->set, v);
    /* A row with no rule admits nothing. */
    if (!r->pin) return 0;
    const char *pinned = r->pin(pins);
    return (pinned[0] || r->unpinned_ok) && strcmp(v, pinned) == 0;
}

/* A name may have one row per endpoint set, each with its own rule. */
static const HeaderRule *header_rule(const char *line, size_t name_len, const char *path_tok) {
    for (int i = 0; HEADER_RULES[i].name; i++)
        if (strlen(HEADER_RULES[i].name) == name_len &&
            strncmp(line, HEADER_RULES[i].name, name_len) == 0 &&
            strstr(HEADER_RULES[i].endpoints, path_tok))
            return &HEADER_RULES[i];
    return NULL;
}

/* A newer /snapshot can change the snapshot id mid-request, so its mismatch
 * is reportable; any other mismatch is a forgery. */
static EgressAdmit header_value_refusal(ValRule rule) {
    return rule == V_SNAP_ID ? EGRESS_ADMIT_STALE_SNAPSHOT_ID
                             : EGRESS_ADMIT_BAD_HEADER_VALUE;
}

EgressAdmit egress_admit_headers(const EgressPins *pins, const EgressRequest *req) {
    char path[128];
    egress_url_path(&pins->policy, req->url, path, sizeof(path));
    char path_tok[132];
    (void)snprintf(path_tok, sizeof(path_tok), " %s ", path);
    const PinView view = {&pins->policy, egress_names_second_index(&pins->policy, req)
                                             ? &pins->second : &pins->capture};
    for (int i = 0; req->headers && req->headers[i]; i++) {
        const char *line = req->headers[i];
        if (strlen(line) > EGRESS_MAX_HEADER_LEN)
            return EGRESS_ADMIT_OVERLONG_HEADER;
        const char *colon = strchr(line, ':');
        if (!colon) return EGRESS_ADMIT_BAD_HEADER;
        const HeaderRule *hr = header_rule(line, (size_t)(colon - line), path_tok);
        if (!hr) return EGRESS_ADMIT_BAD_HEADER;
        const char *v = colon + 1;
        while (*v == ' ') v++;
        if (!value_ok(&view, hr->rule, v)) return header_value_refusal(hr->rule);
    }
    return EGRESS_ADMIT_OK;
}
