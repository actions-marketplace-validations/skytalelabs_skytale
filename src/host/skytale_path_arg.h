/* search's file-path arguments ('dependencies_file', 'code_file'), read in the host.
 * The planner cannot open files, so the host opens each read-only, checks it is a
 * regular file within SKYTALE_PATH_ARG_MAX, and passes its contents as 'dependencies'
 * or 'code'. The planner never sees the path; a call with no 'filename' gets the
 * path's last component as one. */
#ifndef SKYTALE_PATH_ARG_H
#define SKYTALE_PATH_ARG_H

#include <stddef.h>

#include "json_rpc.h"
#include "strbuf.h"

/* The largest file read from a path argument. */
#define SKYTALE_PATH_ARG_MAX (64u << 20)

typedef enum {
    SKYTALE_PATH_ARG_NONE = 0,     /* no path argument: relay the call as it came */
    SKYTALE_PATH_ARG_INLINED = 1,  /* `call` holds the rewritten request line */
    SKYTALE_PATH_ARG_REFUSED = -1, /* `out` holds the tool answer saying why */
} SkytalePathArg;

/* For the request line `line` of the search tools/call `req`. */
SkytalePathArg skytale_path_arg_inline(const char *line, size_t len, const JsonRpcReq *req,
                               Strbuf *call, Strbuf *out);

#endif /* SKYTALE_PATH_ARG_H */
