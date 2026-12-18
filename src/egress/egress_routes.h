/* The routes a run can be granted, one bit each. A run is granted its
 * mode's routes; a path outside the grant is refused, so a mode that only
 * reads the allowance cannot send a search. */
#ifndef SKYTALE_EGRESS_ROUTES_H
#define SKYTALE_EGRESS_ROUTES_H

typedef enum {
    EGRESS_ROUTE_SEARCH = 1 << 0,        /* an encrypted search */
    EGRESS_ROUTE_KEYS = 1 << 1,       /* the computation keys, uploaded */
    EGRESS_ROUTE_SNAPSHOT = 1 << 2,   /* which index is live */
    EGRESS_ROUTE_WARMUP = 1 << 3,     /* the index's encrypted warmup file */
    EGRESS_ROUTE_UP = 1 << 4,         /* is the server there, and the key good */
    EGRESS_ROUTE_USAGE = 1 << 5,      /* the account's allowance */
    EGRESS_ROUTE_RELEASE = 1 << 7,    /* the newest release's version */
    EGRESS_ROUTE_LEDGER = 1 << 8,     /* the published record of an index */
    EGRESS_ROUTE_SIGNUP = 1 << 9,     /* the address the user signs up with, and its code */
    EGRESS_ROUTES_ALL = EGRESS_ROUTE_SEARCH | EGRESS_ROUTE_KEYS | EGRESS_ROUTE_SNAPSHOT |
                        EGRESS_ROUTE_WARMUP | EGRESS_ROUTE_UP | EGRESS_ROUTE_USAGE |
                        EGRESS_ROUTE_RELEASE | EGRESS_ROUTE_LEDGER |
                        EGRESS_ROUTE_SIGNUP
} EgressRoute;

#endif
