/* Keeps the FHE secret key out of crash dumps. Each entry point applies,
 * first: RLIMIT_CORE = 0 (no core file) and, on Linux, PR_SET_DUMPABLE = 0,
 * which also blocks pipe-handler cores and ptrace attach by same-user
 * processes. */
#ifndef SKYTALE_DUMP_GUARD_H
#define SKYTALE_DUMP_GUARD_H

#include <stddef.h>
#include <sys/resource.h>

/* LeakSanitizer needs ptrace, so an ASan build skips the prctl. Shipped
 * builds are not sanitized. */
#if defined(__SANITIZE_ADDRESS__)
#define SKYTALE_DUMP_GUARD_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SKYTALE_DUMP_GUARD_ASAN 1
#endif
#endif

#if defined(__linux__) && !defined(SKYTALE_DUMP_GUARD_ASAN)
#define SKYTALE_DUMP_GUARD_PRCTL 1
#include <sys/prctl.h>
#endif

/* Result bits: which protection did not take. Reported, never fatal. */
#define DUMP_GUARD_CORE_LIMIT_FAILED 1
#define DUMP_GUARD_DUMPABLE_FAILED 2

/* The two kernel calls, injected so their failure paths are testable.
 * `set_undumpable` is NULL without prctl. */
typedef struct {
    int (*set_core_limit)(const struct rlimit *limit);
    int (*set_undumpable)(void);
} DumpGuardCalls;

static inline int dump_guard_set_core_limit(const struct rlimit *limit) {
    return setrlimit(RLIMIT_CORE, limit);
}

#ifdef SKYTALE_DUMP_GUARD_PRCTL
static inline int dump_guard_set_undumpable(void) {
    return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
}
#endif

/* Forbid core dumps through `calls`; 0 when every protection took. */
static inline int dump_guard_apply_with(const DumpGuardCalls *calls) {
    const struct rlimit no_core = {0, 0};
    int failed = calls->set_core_limit(&no_core) == 0
                     ? 0 : DUMP_GUARD_CORE_LIMIT_FAILED;
    if (calls->set_undumpable != NULL && calls->set_undumpable() != 0)
        failed |= DUMP_GUARD_DUMPABLE_FAILED;
    return failed;
}

static inline DumpGuardCalls dump_guard_real_calls(void) {
#ifdef SKYTALE_DUMP_GUARD_PRCTL
    DumpGuardCalls calls = {dump_guard_set_core_limit, dump_guard_set_undumpable};
#else
    DumpGuardCalls calls = {dump_guard_set_core_limit, NULL};
#endif
    return calls;
}

/* Forbid core dumps of this process; 0 when every protection took. */
static inline int dump_guard_apply(void) {
    const DumpGuardCalls calls = dump_guard_real_calls();
    return dump_guard_apply_with(&calls);
}

#endif /* SKYTALE_DUMP_GUARD_H */
