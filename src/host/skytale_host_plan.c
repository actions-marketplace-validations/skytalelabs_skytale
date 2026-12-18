#include "skytale_host_plan.h"

/* What entering the index stage asks for: which index is live, its
 * warmup file, its published record and the newest release's version. */
#define INDEX_ROUTES \
    (EGRESS_ROUTE_SNAPSHOT | EGRESS_ROUTE_WARMUP | EGRESS_ROUTE_LEDGER | EGRESS_ROUTE_RELEASE)
/* An encrypted search, and the computation keys it is answered under. */
#define SEARCH_ROUTES (EGRESS_ROUTE_SEARCH | EGRESS_ROUTE_KEYS)

static const unsigned STAGE_ROUTES[SKYTALE_STAGES] = {
    [SKYTALE_STAGE_INDEX] = INDEX_ROUTES,
};

static const SkytaleModePlan MODES[SKYTALE_MODE_COUNT] = {
    [SKYTALE_MODE_MCP] = {SKYTALE_STAGE_INDEX,
                      SEARCH_ROUTES | EGRESS_ROUTE_UP | EGRESS_ROUTE_USAGE | EGRESS_ROUTE_SIGNUP},
    [SKYTALE_MODE_SETUP] = {SKYTALE_STAGE_FLAGS, 0},
    [SKYTALE_MODE_UNINSTALL] = {SKYTALE_STAGE_HOME, 0},
    [SKYTALE_MODE_REPAIR] = {SKYTALE_STAGE_HOME, 0},
    [SKYTALE_MODE_REFRESH_KEYS] = {SKYTALE_STAGE_EGRESS, EGRESS_ROUTE_KEYS},
    [SKYTALE_MODE_USAGE] = {SKYTALE_STAGE_EGRESS, EGRESS_ROUTE_USAGE},
    [SKYTALE_MODE_SIGNUP] = {SKYTALE_STAGE_EGRESS, EGRESS_ROUTE_SIGNUP},
    [SKYTALE_MODE_SIGNUP_CODE] = {SKYTALE_STAGE_EGRESS, EGRESS_ROUTE_SIGNUP},
    [SKYTALE_MODE_COMPAT] = {SKYTALE_STAGE_INDEX, 0},
    /* The check is one encrypted search answered under the uploaded keys. */
    [SKYTALE_MODE_VERIFY] = {SKYTALE_STAGE_INDEX, SEARCH_ROUTES},
    [SKYTALE_MODE_CHECK_SEARCH] = {SKYTALE_STAGE_INDEX, SEARCH_ROUTES},
    [SKYTALE_MODE_AUDIT] = {SKYTALE_STAGE_INDEX, SEARCH_ROUTES},
    [SKYTALE_MODE_KNOWN_ANSWERS] = {SKYTALE_STAGE_INDEX, SEARCH_ROUTES},
};

unsigned skytale_host_stage_routes(SkytaleStage stage) {
    return STAGE_ROUTES[stage];
}

const SkytaleModePlan *skytale_host_mode_plan(SkytaleMode mode) {
    return &MODES[mode];
}

unsigned skytale_host_mode_routes(SkytaleMode mode) {
    unsigned routes = MODES[mode].routes;
    for (int s = 0; s <= (int)MODES[mode].ends_at; s++) routes |= STAGE_ROUTES[s];
    return routes;
}
