/* One tool call from the host's side of the pipe: send it, serve the planner's searches
 * until its RESULT line, within PLANNER_CALL_SEARCH_CAP and PLANNER_CALL_REKEY_CAP.
 * A bad frame or a RELOAD stops the planner; restarting is the caller's. */
#ifndef SKYTALE_PLANNER_CALL_H
#define SKYTALE_PLANNER_CALL_H

#include <stddef.h>
#include <stdint.h>

#include "search_service.h"
#include "planner_link.h"
#include "strbuf.h"

/* The most searches one call may ask for: it bounds a runaway planner. */
#define PLANNER_CALL_SEARCH_CAP 12288
/* The most key uploads one call may ask for, for the same reason. */
#define PLANNER_CALL_REKEY_CAP 4

typedef struct {
    PlannerLink *link;
    SearchService *searches;
    uint32_t next_call_id;
    uint32_t search_cap;           /* PLANNER_CALL_SEARCH_CAP unless the caller lowers it */
} PlannerCaller;

void planner_caller_init(PlannerCaller *c, PlannerLink *link, SearchService *searches);

/* The call to run: a JSON-RPC line, and whether an update landed. */
typedef struct {
    const char *line;
    size_t len;
    uint8_t update_pending;
} PlannerCallRequest;

/* Where the answer goes: the response line in *out, the failure reason in
 * err (err_cap bytes). */
typedef struct {
    Strbuf *out;
    char *err;
    size_t err_cap;
} PlannerCallReply;

typedef enum {
    PLANNER_CALL_ANSWERED = 0,      /* the response line is in reply->out */
    PLANNER_CALL_SNAPSHOT_CHANGED,  /* the planner asked for the index to be loaded again */
    PLANNER_CALL_FAULT,             /* the planner broke the exchange or is not running */
} PlannerCallOutcome;

/* Run `req` as a call, once. ANSWERED with the planner's response line in
 * reply->out (no newline added); otherwise the reason is in reply->err and
 * the planner has been stopped. */
PlannerCallOutcome planner_caller_call(PlannerCaller *c, const PlannerCallRequest *req,
                                       const PlannerCallReply *reply);

#endif /* SKYTALE_PLANNER_CALL_H */
