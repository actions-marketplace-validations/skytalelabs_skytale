/* The path shape of the published snapshot records the client may fetch,
 * behind the ledger row of the endpoint allowlist (egress_url_policy.h).
 * The record name comes from the server, so it is held to a fixed charset
 * and length, leaving no room for query text.
 */
#ifndef SKYTALE_EGRESS_LEDGER_RULE_H
#define SKYTALE_EGRESS_LEDGER_RULE_H

#include <stddef.h>
#include <string.h>

#include "client_product.h"
#include "snapshot_body.h"

#define EGRESS_LEDGER_ROWS 1

#define EGRESS_LEDGER_PATH_PREFIX "/releases/skytale-snapshots"

#if EGRESS_LEDGER_ROWS
static inline int egress_ledger_name(const char *name, size_t len) {
    if (len > SNAPSHOT_LEDGER_ID_MAX) return 0;
    for (size_t i = 0; i < len; i++)
        if (!strchr("abcdefghijklmnopqrstuvwxyz"
                    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-", (unsigned char)name[i]))
            return 0;
    return 1;
}

/* 1 for "<prefix>/<record name>.json" and its ".sig", with a non-empty name. */
static inline int egress_ledger_path(const char *path, size_t len) {
    static const char pre[] = EGRESS_LEDGER_PATH_PREFIX "/";
    static const char suf[] = ".json";
    static const char sig[] = ".sig";
    size_t pl = sizeof(pre) - 1, sl = sizeof(suf) - 1, gl = sizeof(sig) - 1;
    if (len <= pl || strncmp(path, pre, pl) != 0) return 0;
    size_t rest = len - pl;
    if (rest > gl && memcmp(path + len - gl, sig, gl) == 0) rest -= gl;
    if (rest <= sl || memcmp(path + pl + rest - sl, suf, sl) != 0) return 0;
    return egress_ledger_name(path + pl, rest - sl);
}
#else
static inline int egress_ledger_path(const char *path, size_t len) {
    (void)path;
    (void)len;
    return 0;
}
#endif

#endif /* SKYTALE_EGRESS_LEDGER_RULE_H */
