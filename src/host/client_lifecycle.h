/* The client's lifecycle as a reconciler: observed facts map to one state
 * (client_state_of) and each state to one action (client_reconcile_action).
 * The state is derived on every look and never stored. Pure: no I/O. */
#ifndef SKYTALE_CLIENT_LIFECYCLE_H
#define SKYTALE_CLIENT_LIFECYCLE_H

/* What the client's owners say right now. */
typedef struct {
    int offline;          /* this run sends no request, so no index can be fetched */
    int planner_alive;    /* the planner process is up */
    int index_loaded;     /* the index is loaded into that planner */
    int key_refused;      /* the server refused the API key itself, and it still stands */
} ClientFacts;

/* How long a refused API key stays refused before the server is asked again. */
#define CLIENT_KEY_REFUSAL_STANDS_MS 60000L

static inline int client_key_refusal_stands(long refused_at_ms, long now_ms) {
    return now_ms - refused_at_ms < CLIENT_KEY_REFUSAL_STANDS_MS;
}

/* How the last forward of a request ended. Any ending but an answer leaves
 * the planner stopped, since its state can no longer be trusted. */
typedef enum {
    CLIENT_CALL_NONE = 0,          /* not forwarded yet */
    CLIENT_CALL_ANSWERED,
    CLIENT_CALL_SNAPSHOT_CHANGED,  /* the server moved to another snapshot mid-request */
    CLIENT_CALL_PLANNER_FAULT,     /* the planner went away or broke the exchange */
} ClientCallOutcome;

/* How this request's index load ended. A load is tried once per request. */
typedef enum {
    CLIENT_LOAD_NONE = 0,            /* not tried, or it left nothing to say */
    CLIENT_LOAD_ALLOWANCE_SPENT,     /* the account's allowance is used up */
    CLIENT_LOAD_SERVER_UNAVAILABLE,  /* the server answered with its own failure */
    CLIENT_LOAD_INCOMPATIBLE,        /* this release and the index do not fit */
    CLIENT_LOAD_UNUSABLE,            /* fetched or cached, and not readable */
    CLIENT_LOAD_RATE_LIMITED,        /* the server is limiting this key's requests */
} ClientLoadOutcome;

/* Everything one look takes in: the client, and the request in hand. */
typedef struct {
    ClientFacts client;
    int needs_index;          /* the request reads the index */
    ClientLoadOutcome load;   /* how its index load ended */
    ClientCallOutcome last;   /* how its last forward ended */
    int forwards;             /* times it has been forwarded */
} ClientObserved;

typedef enum {
    CLIENT_READY = 0,     /* the request can be forwarded */
    CLIENT_ANSWERED,      /* the request has its answer */
    CLIENT_FAILED,        /* the request ended badly and earns no further run */
    CLIENT_OFFLINE,       /* no index, and none can be fetched */
    CLIENT_KEY_REFUSED,   /* no index, and asking again is refused again */
    CLIENT_PLANNER_DOWN,  /* nothing to forward to or load an index into */
    CLIENT_ALLOWANCE_SPENT,      /* no index: the allowance is used up */
    CLIENT_SERVER_UNAVAILABLE,   /* no index: the server is failing */
    CLIENT_INCOMPATIBLE,         /* no index: this release cannot read it */
    CLIENT_INDEX_UNUSABLE,       /* no index: what was loaded is not readable */
    CLIENT_RATE_LIMITED,         /* no index: this key has spent a request budget */
    CLIENT_NO_INDEX,      /* a planner with no index, and no load tried yet */
    CLIENT_STATE_COUNT
} ClientState;

typedef enum {
    CLIENT_ACT_FORWARD = 0,    /* hand the request to the planner */
    CLIENT_ACT_DONE,           /* return the answer */
    CLIENT_ACT_FAIL,           /* return the last forward's own reason */
    CLIENT_ACT_REFUSE,         /* answer with the state's reason; no repair applies */
    CLIENT_ACT_START_PLANNER,  /* start a new planner, which holds no index */
    CLIENT_ACT_LOAD_INDEX,     /* the handshake and the warmup, into the planner */
} ClientAction;

/* One forward, plus one retry after a snapshot change. A planner fault may
 * be the request's own doing, so it gets no retry. */
#define CLIENT_FORWARDS_PER_REQUEST 2

/* The first row that holds, most final first. A request that ended on a
 * snapshot change read the index, whatever it said it needed. */
static inline ClientState client_state_of(const ClientObserved *o) {
    const ClientFacts *f = &o->client;
    if (o->last == CLIENT_CALL_ANSWERED) return CLIENT_ANSWERED;
    if (o->last == CLIENT_CALL_PLANNER_FAULT) return CLIENT_FAILED;
    const int changed = o->last == CLIENT_CALL_SNAPSHOT_CHANGED;
    if (changed && o->forwards >= CLIENT_FORWARDS_PER_REQUEST) return CLIENT_FAILED;
    const int needs_index = o->needs_index || changed;
    if (f->planner_alive && (f->index_loaded || !needs_index)) return CLIENT_READY;
    if (needs_index && f->offline) return CLIENT_OFFLINE;
    if (needs_index && f->key_refused) return CLIENT_KEY_REFUSED;
    if (!f->planner_alive) return CLIENT_PLANNER_DOWN;
    static const ClientState after_load[] = {
        [CLIENT_LOAD_NONE] = CLIENT_NO_INDEX,
        [CLIENT_LOAD_ALLOWANCE_SPENT] = CLIENT_ALLOWANCE_SPENT,
        [CLIENT_LOAD_SERVER_UNAVAILABLE] = CLIENT_SERVER_UNAVAILABLE,
        [CLIENT_LOAD_INCOMPATIBLE] = CLIENT_INCOMPATIBLE,
        [CLIENT_LOAD_UNUSABLE] = CLIENT_INDEX_UNUSABLE, [CLIENT_LOAD_RATE_LIMITED] = CLIENT_RATE_LIMITED,
    };
    return after_load[o->load];
}

/* What `state` does. A successful repair leads to the next row: a planner,
 * then its index, then READY. */
static inline ClientAction client_reconcile_action(ClientState state) {
    static const ClientAction table[CLIENT_STATE_COUNT] = {
        [CLIENT_READY] = CLIENT_ACT_FORWARD,
        [CLIENT_ANSWERED] = CLIENT_ACT_DONE,
        [CLIENT_FAILED] = CLIENT_ACT_FAIL,
        [CLIENT_OFFLINE] = CLIENT_ACT_REFUSE,
        [CLIENT_KEY_REFUSED] = CLIENT_ACT_REFUSE,
        [CLIENT_PLANNER_DOWN] = CLIENT_ACT_START_PLANNER,
        [CLIENT_ALLOWANCE_SPENT] = CLIENT_ACT_REFUSE,
        [CLIENT_SERVER_UNAVAILABLE] = CLIENT_ACT_REFUSE,
        [CLIENT_INCOMPATIBLE] = CLIENT_ACT_REFUSE,
        [CLIENT_INDEX_UNUSABLE] = CLIENT_ACT_REFUSE, [CLIENT_RATE_LIMITED] = CLIENT_ACT_REFUSE,
        [CLIENT_NO_INDEX] = CLIENT_ACT_LOAD_INDEX,
    };
    return table[state];
}

/* What the user can do about a request that stopped in `state`; NULL for a
 * state no request stops in. A rate-limited request never advises --repair. */
static inline const char *client_state_remedy(ClientState state) {
    static const char *const remedies[CLIENT_STATE_COUNT] = {
        [CLIENT_FAILED] = "run the request again",
        [CLIENT_OFFLINE] = "run without --offline",
        [CLIENT_KEY_REFUSED] = "check the API key",
        [CLIENT_PLANNER_DOWN] = "start the client again",
        [CLIENT_ALLOWANCE_SPENT] = "wait for the allowance to reset, or upgrade",
        [CLIENT_SERVER_UNAVAILABLE] = "try again in a minute",
        [CLIENT_INCOMPATIBLE] = "update the client", [CLIENT_INDEX_UNUSABLE] = "run --repair",
        [CLIENT_RATE_LIMITED] = "wait the time the server named",
        [CLIENT_NO_INDEX] = "run --repair",
    };
    return remedies[state];
}

/* The longest chain of repairs after one look: a planner, then its index. */
#define CLIENT_REPAIRS_PER_LOOK 2

/* 1 for actions that change the client and leave the request unchanged. */
static inline int client_action_is_repair(ClientAction act) {
    return act == CLIENT_ACT_START_PLANNER || act == CLIENT_ACT_LOAD_INDEX;
}

/* Names for the journal and for a refused request's error line. */
static inline const char *client_state_name(ClientState state) {
    static const char *const names[CLIENT_STATE_COUNT] = {
        [CLIENT_READY] = "ready", [CLIENT_ANSWERED] = "answered",
        [CLIENT_FAILED] = "failed", [CLIENT_OFFLINE] = "offline",
        [CLIENT_KEY_REFUSED] = "key refused", [CLIENT_PLANNER_DOWN] = "planner down",
        [CLIENT_ALLOWANCE_SPENT] = "allowance spent",
        [CLIENT_SERVER_UNAVAILABLE] = "server unavailable",
        [CLIENT_INCOMPATIBLE] = "incompatible", [CLIENT_INDEX_UNUSABLE] = "index unusable",
        [CLIENT_RATE_LIMITED] = "rate limited", [CLIENT_NO_INDEX] = "no index",
    };
    return names[state];
}

static inline const char *client_action_name(ClientAction act) {
    switch (act) {
    case CLIENT_ACT_FORWARD: return "forward";
    case CLIENT_ACT_DONE: return "done";
    case CLIENT_ACT_FAIL: return "fail";
    case CLIENT_ACT_REFUSE: return "refuse";
    case CLIENT_ACT_START_PLANNER: return "start the planner";
    case CLIENT_ACT_LOAD_INDEX: return "load the index";
    }
    return "?";
}

#endif /* SKYTALE_CLIENT_LIFECYCLE_H */
