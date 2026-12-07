/* Which corpus a `search` call searches, read off its arguments: one inline rule
 * the host and the planner share. A diff wins; otherwise code wins over
 * dependencies, which then only pin the code's imports. */
#ifndef SKYTALE_SEARCH_MODE_H
#define SKYTALE_SEARCH_MODE_H

#include "json_rpc.h"

typedef enum {
    SKYTALE_SEARCH_NONE = 0,     /* nothing named to search: the call is refused */
    SKYTALE_SEARCH_DEPENDENCIES, /* a manifest, lockfile or SBOM: pins checked by version */
    SKYTALE_SEARCH_CODE,         /* a source file: its imports and copied code */
    SKYTALE_SEARCH_DIFF,         /* a unified diff: both, for what it adds */
} SkytaleSearchMode;

static inline SkytaleSearchMode skytale_search_mode(const JsonRpcReq *req) {
    if (req->param_diff.len) return SKYTALE_SEARCH_DIFF;
    if (req->param_code.len || req->param_code_file.len) return SKYTALE_SEARCH_CODE;
    if (req->param_dependencies.len || req->param_dependencies_file.len)
        return SKYTALE_SEARCH_DEPENDENCIES;
    return SKYTALE_SEARCH_NONE;
}

#endif /* SKYTALE_SEARCH_MODE_H */
