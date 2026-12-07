/* The environment-derived half of the egress policy. The environment is read
 * once, in egress_policy_env_from_process; egress_policy_env_parse reads no
 * process state. */
#ifndef SKYTALE_EGRESS_POLICY_ENV_H
#define SKYTALE_EGRESS_POLICY_ENV_H

#include <stdint.h>



/* Raw values; NULL when the variable is unset. */
typedef struct {
    const char *trace_states;     /* SKYTALE_TRACE_STATES */
    const char *search_timeout;      /* SKYTALE_SEARCH_TIMEOUT */
    const char *timing;           /* SKYTALE_TIMING */
} EgressPolicyEnvRaw;

typedef struct {
    int trace_states;
    int timing_enabled;
    long search_timeout_s;
    uint32_t jitter_seed;
} EgressPolicyEnv;

EgressPolicyEnv egress_policy_env_parse(const EgressPolicyEnvRaw *raw,
                                        uint32_t jitter_seed);

/* The one read site for each variable above. */
EgressPolicyEnv egress_policy_env_from_process(uint32_t jitter_seed);

#endif /* SKYTALE_EGRESS_POLICY_ENV_H */
