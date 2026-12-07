#include "egress_policy_env.h"

#include <stdlib.h>

#include "search_channel.h"     /* search_timeout_parse */
#include "trace_build.h"     /* SKYTALE_TRACES_ENABLED */

/* On only when the value starts with "1"; always off in a release build. */
static int trace_flag_on(const char *value) {
#if SKYTALE_TRACES_ENABLED
    return value && value[0] == '1';
#else
    (void)value;
    return 0;
#endif
}

EgressPolicyEnv egress_policy_env_parse(const EgressPolicyEnvRaw *raw,
                                        uint32_t jitter_seed) {
    EgressPolicyEnv env = {
        .trace_states = trace_flag_on(raw->trace_states),
        /* Presence alone turns timing on. */
        .timing_enabled = raw->timing != NULL,
        .search_timeout_s = search_timeout_parse(raw->search_timeout),
        .jitter_seed = jitter_seed,
    };
    return env;
}

EgressPolicyEnv egress_policy_env_from_process(uint32_t jitter_seed) {
    const EgressPolicyEnvRaw raw = {
        .trace_states = getenv("SKYTALE_TRACE_STATES"),
        .search_timeout = getenv("SKYTALE_SEARCH_TIMEOUT"),
        .timing = getenv("SKYTALE_TIMING"),
    };
    return egress_policy_env_parse(&raw, jitter_seed);
}
