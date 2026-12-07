/* The stages a run passes through, in order, and for each mode the stage its
 * run ends at.
 * `routes` is what a run may ask the server for (egress_routes.h). The run's
 * whole set is pinned in the egress before its first request, and the egress
 * refuses any other route. */
#ifndef SKYTALE_HOST_PLAN_H
#define SKYTALE_HOST_PLAN_H

#include "egress_routes.h"
#include "skytale_cli.h"

typedef enum {
    SKYTALE_STAGE_FLAGS,     /* the command line and the environment, nothing else */
    SKYTALE_STAGE_HOME,      /* the home directory, the config file, the API key */
    SKYTALE_STAGE_EGRESS,    /* the install id, the egress policy, the key store */
    SKYTALE_STAGE_PLANNER,   /* the sandboxed planner, started */
    SKYTALE_STAGE_INDEX,     /* the index loaded, the update check started */
    SKYTALE_STAGES
} SkytaleStage;

typedef struct {
    SkytaleStage ends_at;    /* the last stage its run enters */
    unsigned routes;     /* the EgressRoute set it adds to its stages' */
} SkytaleModePlan;

/* The EgressRoute set entering `stage` needs; it must be below SKYTALE_STAGES. */
unsigned skytale_host_stage_routes(SkytaleStage stage);

/* The row of `mode`, which must be below SKYTALE_MODE_COUNT. */
const SkytaleModePlan *skytale_host_mode_plan(SkytaleMode mode);

/* Every route a run of `mode` may use: its stages' and its own. */
unsigned skytale_host_mode_routes(SkytaleMode mode);

#endif /* SKYTALE_HOST_PLAN_H */
