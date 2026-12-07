#include "client_request.h"

static ClientState look(const ClientRequestDeps *d, ClientObserved *o) {
    o->client = d->facts(d->ctx);
    return client_state_of(o);
}

/* Run repairs until the state needs none. A state that still names a repair
 * is one a repair left unchanged, which means it failed. */
static ClientState settle(const ClientRequestDeps *d, ClientObserved *o) {
    ClientState st = look(d, o);
    for (int i = 0; i < CLIENT_REPAIRS_PER_LOOK; i++) {
        const ClientAction act = client_reconcile_action(st);
        if (!client_action_is_repair(act)) break;
        d->journal(d->ctx, st, act);
        if (act == CLIENT_ACT_START_PLANNER) d->start_planner(d->ctx);
        else o->load = d->load_index(d->ctx);
        const ClientState next = look(d, o);
        if (next == st) break;
        st = next;
    }
    return st;
}

static ClientState refused(const ClientRequestDeps *d, ClientState st) {
    d->journal(d->ctx, st, CLIENT_ACT_REFUSE);
    return st;
}

ClientState client_request_prepare(const ClientRequestDeps *d, int needs_index) {
    ClientObserved o = {.needs_index = needs_index};
    const ClientState st = settle(d, &o);
    return st == CLIENT_READY ? st : refused(d, st);
}

ClientState client_request_run(const ClientRequestDeps *d, void *call) {
    ClientObserved o = {0};
    for (;;) {
        const ClientState st = settle(d, &o);
        const ClientAction act = client_reconcile_action(st);
        if (act == CLIENT_ACT_DONE) return st;
        if (client_action_is_repair(act) || act == CLIENT_ACT_REFUSE) return refused(d, st);
        if (act == CLIENT_ACT_FAIL) {
            d->journal(d->ctx, st, act);
            return st;
        }
        o.last = d->call(d->ctx, call);
        o.forwards++;
    }
}
