/* One request through the client lifecycle (client_lifecycle.h): observe,
 * run the action the state names, and observe again, until the request is
 * answered, failed or refused. */
#ifndef SKYTALE_CLIENT_REQUEST_H
#define SKYTALE_CLIENT_REQUEST_H

#include "client_lifecycle.h"

typedef struct {
    ClientFacts (*facts)(void *ctx);
    /* A new planner, holding no index. Its failure shows in the facts. */
    void (*start_planner)(void *ctx);
    /* Load the index into the running planner; how it ended. */
    ClientLoadOutcome (*load_index)(void *ctx);
    /* Forward `call` to the planner once. Every ending but ANSWERED leaves
     * the planner stopped. Never returns CLIENT_CALL_NONE. */
    ClientCallOutcome (*call)(void *ctx, void *call);
    /* Records each repair, refusal or failure. */
    void (*journal)(void *ctx, ClientState state, ClientAction act);
    void *ctx;
} ClientRequestDeps;

/* Repair until a request with this need could be forwarded, without
 * forwarding anything. CLIENT_READY, or the state it is refused in. */
ClientState client_request_prepare(const ClientRequestDeps *d, int needs_index);

/* Run `call` to its end: CLIENT_ANSWERED, CLIENT_FAILED, or the state a
 * repair could not leave. */
ClientState client_request_run(const ClientRequestDeps *d, void *call);

#endif /* SKYTALE_CLIENT_REQUEST_H */
